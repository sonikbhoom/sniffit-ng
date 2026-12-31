#define _XOPEN_SOURCE 700

#include "sniffit_ng/arp_config.h"
#include "sniffit_ng/config.h"
#include "sniffit_ng/config_profiles.h"

#include <assert.h>
#include <poll.h>
#include <pty.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static char directory[256];

static const char *in_directory(const char *name)
{
    static char paths[64][512];
    static unsigned int next;
    char *path;

    assert(next < 64U);
    path = paths[next++];
    (void)snprintf(path, sizeof(paths[0]), "%s/%s", directory, name);
    return path;
}

static void write_file(const char *path, const char *text)
{
    FILE *stream = fopen(path, "w");

    assert(stream != NULL && fputs(text, stream) >= 0 && fclose(stream) == 0);
}

static const char *read_file(const char *path)
{
    static char buffers[2][65536];
    static unsigned int next;
    char *buffer = buffers[next++ % 2U];
    FILE *stream = fopen(path, "r");
    size_t length;

    assert(stream != NULL);
    length = fread(buffer, 1U, sizeof(buffers[0]) - 1U, stream);
    buffer[length] = '\0';
    assert(fclose(stream) == 0);
    return buffer;
}

static bool update(const char *path, const struct sn_config_profile *profile,
                   const char *answer, const char *report_path)
{
    FILE *answers = NULL;
    FILE *report = fopen(report_path, "w");
    bool updated;

    assert(report != NULL);
    if (answer != NULL) {
        write_file(in_directory("answers"), answer);
        answers = fopen(in_directory("answers"), "r");
        assert(answers != NULL);
    }
    updated = sn_config_update(path, profile, NULL, answers, report);
    assert(fclose(report) == 0);
    if (answers != NULL) {
        assert(fclose(answers) == 0);
    }
    return updated;
}

static struct sn_app_config load(const char *path)
{
    struct sn_app_config config;
    char error[256];

    sn_config_init(&config);
    assert(sn_config_load_file(path, &config, error, sizeof(error)));
    return config;
}

static void test_new_file_matches_example(void)
{
    const char *path = in_directory("new/sniffit-ng/config");
    const char *report = in_directory("report");
    struct stat info;

    assert(update(path, &sn_sniffit_config_profile, NULL, report));
    assert(strcmp(read_file(path), sn_sniffit_config_profile.template_text) == 0);
    assert(stat(path, &info) == 0 && (info.st_mode & 0777U) == 0600U);
    assert(stat(in_directory("new"), &info) == 0 && (info.st_mode & 0777U) == 0700U);
    assert(strstr(read_file(report), "Created") != NULL);
}

static void test_outdated_file_keeps_settings(void)
{
    static const char old[] =
        "# my notes\n"
        "startup_delay_ms = 0\n"
        "obsolete_option = 1\n"
        "full_decode = perhaps\n"
        "ui_priority = 22/tcp\n"
        "## User has acknowledged to behave ethically and inspect only authorized traffic.\n"
        "inspect_payloads = true\n"
        "not a setting\n";
    const char *path = in_directory("old");
    const char *report = in_directory("report");
    const char *updated;
    struct sn_app_config config;
    char names[512];
    struct stat info;

    write_file(path, old);
    assert(chmod(path, 0640) == 0);
    assert(sn_config_missing_options(path, &sn_sniffit_config_profile, names,
                                     sizeof(names)) > 0U);
    assert(strstr(names, "theme") != NULL);

    /* Without consent the newer acknowledgment is never added. */
    assert(update(path, &sn_sniffit_config_profile, NULL, report));
    config = load(path);
    assert(config.startup_delay_ms == 0U && config.ui_priority_count == 1U);
    assert(!config.inspect_payloads && !config.decode_acknowledged && !config.full_decode);
    assert(strcmp(read_file(in_directory("old.bak")), old) == 0);
    assert(stat(path, &info) == 0 && (info.st_mode & 0777U) == 0640U);
    updated = read_file(path);
    assert(strstr(updated, "\n# obsolete_option = 1\n") != NULL);
    assert(strstr(updated, "\n# inspect_payloads = true\n") != NULL);
    assert(strstr(read_file(report), "not carried over: full_decode = perhaps") != NULL);
    assert(strstr(read_file(report), "not carried over: not a setting") != NULL);
    assert(sn_config_missing_options(path, &sn_sniffit_config_profile, names,
                                     sizeof(names)) == 0U);

    /* A current file is left alone. */
    assert(update(path, &sn_sniffit_config_profile, NULL, report));
    assert(strstr(read_file(report), "up to date") != NULL);
    assert(access(in_directory("old.bak.1"), F_OK) != 0);

    /* With consent the setting survives. */
    write_file(path, old);
    assert(update(path, &sn_sniffit_config_profile, "y\n", report));
    config = load(path);
    assert(config.inspect_payloads && config.decode_acknowledged);
    assert(strcmp(read_file(in_directory("old.bak.1")), old) == 0);
}

static void test_requested_theme_is_stored(void)
{
    const char *path = in_directory("themed");
    struct sn_app_config config;
    struct stat info;
    FILE *report = fopen(in_directory("report"), "w");

    assert(report != NULL);
    write_file(path, "startup_delay_ms = 7\ntheme = neo\n");
    assert(chmod(path, 0640) == 0);
    assert(sn_config_update(path, &sn_sniffit_config_profile, "theme = cool", NULL, report));
    config = load(path);
    assert(strcmp(config.theme, "cool") == 0 && config.startup_delay_ms == 7U);
    assert(stat(path, &info) == 0 && (info.st_mode & 0777U) == 0640U && info.st_gid == getegid());

    /* A missing file is created with the request. */
    path = in_directory("themed-new");
    assert(sn_config_update(path, &sn_sniffit_config_profile, "theme = unicorn", NULL, report));
    assert(strcmp(load(path).theme, "unicorn") == 0);
    assert(fclose(report) == 0);
}

static void test_acknowledgment_is_never_invented(void)
{
    const char *path = in_directory("unacknowledged");

    write_file(path, "inspect_payloads = true\ntcp = raw\n");
    assert(update(path, &sn_sniffit_config_profile, "y\ny\n", in_directory("report")));
    struct sn_app_config config = load(path);
    assert(!config.inspect_payloads && !config.decode_acknowledged);
}

static void test_renamed_key(void)
{
    struct sn_config_profile profile = sn_sniffit_config_profile;
    const char *path = in_directory("renamed");

    profile.renamed[0].from = "splash_ms";
    profile.renamed[0].to = "startup_delay_ms";
    write_file(path, "splash_ms = 25\n");
    assert(update(path, &profile, NULL, in_directory("report")));
    assert(load(path).startup_delay_ms == 25U);
}

static void test_symlink_is_kept(void)
{
    const char *target = in_directory("dotfile");
    const char *link_path = in_directory("link");
    struct stat info;

    write_file(target, "startup_delay_ms = 7\n");
    assert(symlink(target, link_path) == 0);
    assert(update(link_path, &sn_sniffit_config_profile, NULL, in_directory("report")));
    assert(lstat(link_path, &info) == 0 && S_ISLNK(info.st_mode));
    assert(load(target).startup_delay_ms == 7U);
}

static void test_arp_update(void)
{
    const char *path = in_directory("arp");
    const char *report = in_directory("report");
    struct sn_arp_config config;
    char error[256];

    /* Logging defaults to on, so a file without a directory cannot load as it is. */
    write_file(path, "tui = true\nold_key = 3\nsweep_targets = 5\n");
    assert(update(path, &sn_arp_config_profile, NULL, report));
    assert(sn_arp_config_load(path, &config, error, sizeof(error)));
    assert(config.tui && config.analysis.sweep_targets == 5U);
    assert(!config.rotation.packet_logging && !config.rotation.address_logging);
    assert(strstr(read_file(report), "set so that the file loads: packet_logging = false") != NULL);

    /* A setting that depends on a later one is still kept. */
    write_file(path, "packet_logging = true\nlog_directory = /tmp\nbogus = 1\n");
    assert(update(path, &sn_arp_config_profile, NULL, report));
    assert(sn_arp_config_load(path, &config, error, sizeof(error)));
    assert(config.rotation.packet_logging && strcmp(config.log_directory, "/tmp") == 0);

    assert(update(in_directory("new-arp/config"), &sn_arp_config_profile, NULL, report));
    assert(sn_arp_config_load(in_directory("new-arp/config"), &config, error, sizeof(error)));
    assert(config.tui && !config.rotation.packet_logging);
}

/* Startup on a terminal: a broken file is only rewritten after the user agrees. */
static void run_prepare(const char *path, const char *answer)
{
    int master;
    int status;
    pid_t child = forkpty(&master, NULL, NULL, NULL);
    char output[4096];

    assert(child >= 0);
    if (child == 0) {
        sn_config_prepare(path, false, &sn_sniffit_config_profile);
        _exit(0);
    }
    assert(write(master, answer, strlen(answer)) == (ssize_t)strlen(answer));
    for (;;) {
        struct pollfd input = {.fd = master, .events = POLLIN};

        assert(poll(&input, 1U, 5000) == 1);
        if (read(master, output, sizeof(output)) <= 0) {
            break;
        }
    }
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status));
    assert(close(master) == 0);
}

static void test_startup_prompt(void)
{
    const char *path = in_directory("prompt");
    static const char broken[] = "startup_delay_ms = 9\nobsolete_option = 1\n";

    write_file(path, broken);
    run_prepare(path, "n\n");
    assert(strcmp(read_file(path), broken) == 0);
    run_prepare(path, "y\n");
    assert(load(path).startup_delay_ms == 9U);

    /* A file named on the command line is never created. */
    run_prepare(in_directory("absent"), "y\n");
    assert(access(in_directory("absent"), F_OK) != 0);
}

int main(void)
{
    char command[300];

    (void)snprintf(directory, sizeof(directory), "/tmp/sn-config-update.XXXXXX");
    assert(mkdtemp(directory) != NULL);
    test_new_file_matches_example();
    test_outdated_file_keeps_settings();
    test_requested_theme_is_stored();
    test_acknowledgment_is_never_invented();
    test_renamed_key();
    test_symlink_is_kept();
    test_arp_update();
    test_startup_prompt();
    (void)snprintf(command, sizeof(command), "rm -rf -- '%s'", directory);
    assert(system(command) == 0);
    puts("config update tests passed");
    return 0;
}
