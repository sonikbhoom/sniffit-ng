/* Rebuilds an outdated or broken config file from the current example, keeping its settings. */
#ifndef SNIFFIT_NG_CONFIG_UPDATE_H
#define SNIFFIT_NG_CONFIG_UPDATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

struct sn_config_profile {
    const char *template_text;
    /* NULL-terminated. The first one replaces any legacy acknowledgment. */
    const char *acknowledgments[3];
    const char *legacy_acknowledgments[5];
    /* Keys renamed since older releases; unused entries stay zero. */
    struct {
        const char *from;
        const char *to;
    } renamed[8];
    /* Used, and reported, only if the settings alone cannot make a loadable file. */
    const char *fallback_settings;
    /* Settings of a file created from nothing, and an optional remark about them. */
    const char *new_file_settings;
    const char *new_file_note;
    /* The application's own parser. */
    bool (*loads)(const char *path, char *error, size_t error_capacity);
};

/*
 * Creates path, or rewrites it after saving a backup. assignment is a "key = value" line to store,
 * or NULL. answers may be NULL; consent is then never added. Returns false and leaves the file
 * unchanged on failure.
 */
bool sn_config_update(const char *path, const struct sn_config_profile *profile,
                      const char *assignment, FILE *answers, FILE *report);
/* Lists example options that the file does not mention; returns how many. */
size_t sn_config_missing_options(const char *path, const struct sn_config_profile *profile,
                                 char *names, size_t names_capacity);
/*
 * Interactive runs only: creates a missing default file, offers to update one that does not
 * load, and reports newer options. The caller then loads the file as usual.
 */
void sn_config_prepare(const char *path, bool is_default_path,
                       const struct sn_config_profile *profile);

#endif
