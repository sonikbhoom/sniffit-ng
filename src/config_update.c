#define _XOPEN_SOURCE 700

#include "sniffit_ng/config_update.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define FILE_LIMIT (64U * 1024U)
#define SETTING_LIMIT 128U
#define ACKNOWLEDGMENT_LIMIT 2U
#define KEY_CAPACITY 64U
#define LINE_CAPACITY 1024U
#define PATH_CAPACITY 4096U

struct setting {
    char key[KEY_CAPACITY];
    const char *value;
    const char *line;
    bool accepted;
    bool emitted;
};

struct old_config {
    struct setting settings[SETTING_LIMIT];
    size_t count;
    const char *unreadable[SETTING_LIMIT];
    size_t unreadable_count;
    bool acknowledged[ACKNOWLEDGMENT_LIMIT];
    bool legacy_acknowledged;
};

struct text {
    char *data;
    size_t length;
    size_t capacity;
    bool failed;
};

static void text_add(struct text *text, const char *format, ...)
{
    char line[LINE_CAPACITY * 2U];
    va_list arguments;
    int written;

    va_start(arguments, format);
    written = vsnprintf(line, sizeof(line), format, arguments);
    va_end(arguments);
    if (written < 0 || (size_t)written >= sizeof(line)) {
        text->failed = true;
        return;
    }
    if (text->length + (size_t)written + 1U > text->capacity) {
        size_t capacity = (text->length + (size_t)written + 1U) * 2U;
        char *data = realloc(text->data, capacity);

        if (data == NULL) {
            text->failed = true;
            return;
        }
        text->data = data;
        text->capacity = capacity;
    }
    memcpy(text->data + text->length, line, (size_t)written + 1U);
    text->length += (size_t)written;
}

static char *trim(char *line)
{
    char *end;

    while (isspace((unsigned char)*line)) {
        ++line;
    }
    end = line + strlen(line);
    while (end > line && isspace((unsigned char)end[-1])) {
        --end;
    }
    *end = '\0';
    return line;
}

/* Splits "key = value" or "# key = value". */
static bool parse_setting(const char *line, bool *commented, char key[KEY_CAPACITY],
                          const char **value)
{
    size_t length = 0U;
    const char *cursor = line;

    *commented = *cursor == '#';
    if (*commented) {
        ++cursor;
        while (*cursor == ' ' || *cursor == '\t') {
            ++cursor;
        }
    }
    while (islower((unsigned char)cursor[length]) || isdigit((unsigned char)cursor[length]) ||
           cursor[length] == '_') {
        ++length;
    }
    if (length == 0U || length >= KEY_CAPACITY) {
        return false;
    }
    memcpy(key, cursor, length);
    key[length] = '\0';
    cursor += length;
    while (*cursor == ' ' || *cursor == '\t') {
        ++cursor;
    }
    if (*cursor != '=') {
        return false;
    }
    ++cursor;
    while (*cursor == ' ' || *cursor == '\t') {
        ++cursor;
    }
    *value = cursor;
    return true;
}

/* Copies the next line of text into line and returns the rest, or NULL at the end. */
static const char *next_line(const char *text, char line[LINE_CAPACITY])
{
    const char *end;
    size_t length;

    if (*text == '\0') {
        return NULL;
    }
    end = strchr(text, '\n');
    length = end != NULL ? (size_t)(end - text) : strlen(text);
    (void)snprintf(line, LINE_CAPACITY, "%.*s",
                   (int)(length < LINE_CAPACITY ? length : LINE_CAPACITY - 1U), text);
    return text + length + (end != NULL ? 1U : 0U);
}

static char *read_text(const char *path)
{
    struct stat info;
    char *data = NULL;
    size_t length = 0U;
    int fd = open(path, O_RDONLY | O_NONBLOCK);

    if (fd < 0) {
        return NULL;
    }
    if (fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_size >= 0 &&
        (size_t)info.st_size <= FILE_LIMIT) {
        data = malloc(FILE_LIMIT + 1U);
    }
    while (data != NULL && length < FILE_LIMIT) {
        ssize_t count = read(fd, data + length, FILE_LIMIT - length);

        if (count == 0) {
            break;
        }
        if (count < 0 && errno != EINTR) {
            free(data);
            data = NULL;
        } else if (count > 0) {
            length += (size_t)count;
        }
    }
    (void)close(fd);
    if (data != NULL) {
        data[length] = '\0';
        if (strlen(data) != length) {
            free(data);
            data = NULL;
        }
    }
    return data;
}

/* Splits data in place; old keeps pointers into it. */
static bool parse_old(char *data, const struct sn_config_profile *profile, struct old_config *old)
{
    char *cursor = data;

    while (cursor != NULL && *cursor != '\0') {
        char *end = strchr(cursor, '\n');
        char *line;
        bool commented;
        struct setting setting = {0};

        if (end != NULL) {
            *end = '\0';
        }
        line = trim(cursor);
        cursor = end != NULL ? end + 1 : NULL;
        for (size_t index = 0U;
             index < ACKNOWLEDGMENT_LIMIT && profile->acknowledgments[index] != NULL; ++index) {
            old->acknowledged[index] = old->acknowledged[index] ||
                                       strcmp(line, profile->acknowledgments[index]) == 0;
        }
        for (size_t index = 0U; profile->legacy_acknowledgments[index] != NULL; ++index) {
            old->legacy_acknowledged = old->legacy_acknowledged ||
                                       strcmp(line, profile->legacy_acknowledgments[index]) == 0;
        }
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        if (old->count == SETTING_LIMIT || old->unreadable_count == SETTING_LIMIT) {
            return false;
        }
        if (strlen(line) < LINE_CAPACITY / 2U &&
            parse_setting(line, &commented, setting.key, &setting.value)) {
            for (size_t index = 0U; index < sizeof(profile->renamed) / sizeof(profile->renamed[0]) &&
                                    profile->renamed[index].from != NULL; ++index) {
                if (strcmp(setting.key, profile->renamed[index].from) == 0) {
                    (void)snprintf(setting.key, sizeof(setting.key), "%s",
                                   profile->renamed[index].to);
                }
            }
            setting.line = line;
            old->settings[old->count++] = setting;
        } else {
            old->unreadable[old->unreadable_count++] = line;
        }
    }
    return true;
}

static const char *fallback_value(const char *fallback, const char *wanted,
                                  char line[LINE_CAPACITY])
{
    while ((fallback = next_line(fallback, line)) != NULL) {
        char key[KEY_CAPACITY];
        const char *value;
        bool commented;

        if (parse_setting(line, &commented, key, &value) && strcmp(key, wanted) == 0) {
            return value;
        }
    }
    return NULL;
}

/* The example with accepted settings filled in and every other active line commented out. */
static void compose(const struct sn_config_profile *profile, struct old_config *old,
                    const char *fallback, bool list_rejected, struct text *output)
{
    const char *cursor = profile->template_text;
    bool acknowledgment_written[ACKNOWLEDGMENT_LIMIT] = {false};
    char line[LINE_CAPACITY];
    bool carried_heading = false;
    bool rejected_heading = false;

    output->length = 0U;
    for (size_t index = 0U; index < old->count; ++index) {
        old->settings[index].emitted = false;
    }
    while ((cursor = next_line(cursor, line)) != NULL) {
        char key[KEY_CAPACITY];
        char fallback_line[LINE_CAPACITY];
        const char *template_value;
        const char *value = NULL;
        bool commented;
        bool was_acknowledgment = false;

        for (size_t index = 0U;
             index < ACKNOWLEDGMENT_LIMIT && profile->acknowledgments[index] != NULL; ++index) {
            if (strncmp(line, "# ", 2U) == 0 &&
                strcmp(line + 2, profile->acknowledgments[index]) == 0) {
                text_add(output, "%s\n",
                         old->acknowledged[index] ? profile->acknowledgments[index] : line);
                acknowledgment_written[index] = true;
                was_acknowledgment = true;
            }
        }
        if (was_acknowledgment) {
            continue;
        }
        if (!parse_setting(line, &commented, key, &template_value)) {
            text_add(output, "%s\n", line);
            continue;
        }
        for (size_t index = 0U; value == NULL && index < old->count; ++index) {
            struct setting *setting = &old->settings[index];

            if (setting->accepted && !setting->emitted && strcmp(setting->key, key) == 0) {
                value = setting->value;
                setting->emitted = true;
            }
        }
        if (value == NULL) {
            value = fallback_value(fallback, key, fallback_line);
        }
        if (value != NULL) {
            text_add(output, "%s =%s%s\n", key, value[0] != '\0' ? " " : "", value);
        } else {
            text_add(output, "%s%s\n", commented ? "" : "# ", line);
        }
    }
    for (size_t index = 0U;
         index < ACKNOWLEDGMENT_LIMIT && profile->acknowledgments[index] != NULL; ++index) {
        if (old->acknowledged[index] && !acknowledgment_written[index]) {
            text_add(output, "%s\n", profile->acknowledgments[index]);
        }
    }
    for (size_t index = 0U; index < old->count; ++index) {
        if (old->settings[index].accepted && !old->settings[index].emitted) {
            if (!carried_heading) {
                text_add(output, "\n# Carried over from your previous file.\n");
                carried_heading = true;
            }
            text_add(output, "%s =%s%s\n", old->settings[index].key,
                     old->settings[index].value[0] != '\0' ? " " : "", old->settings[index].value);
        }
    }
    for (size_t index = 0U; list_rejected && index < old->count + old->unreadable_count; ++index) {
        const char *rejected = index < old->count ?
            (old->settings[index].accepted ? NULL : old->settings[index].line) :
            old->unreadable[index - old->count];

        if (rejected != NULL) {
            if (!rejected_heading) {
                text_add(output, "\n# Not carried over (invalid or not supported):\n");
                rejected_heading = true;
            }
            text_add(output, "# %.500s\n", rejected);
        }
    }
}

static bool write_all(int fd, const char *data, size_t length)
{
    while (length > 0U) {
        ssize_t count = write(fd, data, length);

        if (count < 0 && errno != EINTR) {
            return false;
        }
        if (count > 0) {
            data += count;
            length -= (size_t)count;
        }
    }
    return true;
}

/* Keeps the previous file's group, which differs under sg; drops group access if it cannot. */
static bool set_access(int fd, mode_t mode, gid_t group)
{
    if (group != (gid_t)-1 && fchown(fd, (uid_t)-1, group) != 0) {
        mode &= (mode_t)~0070;
    }
    return fchmod(fd, mode) == 0;
}

/* Writes a temporary file beside path and renames it over path. */
static bool replace_file(const char *path, const char *data, mode_t mode, gid_t group)
{
    char temporary[PATH_CAPACITY];
    int written = snprintf(temporary, sizeof(temporary), "%s.XXXXXX", path);
    bool complete;
    int fd;

    if (written < 0 || (size_t)written >= sizeof(temporary) || (fd = mkstemp(temporary)) < 0) {
        return false;
    }
    complete = write_all(fd, data, strlen(data)) && set_access(fd, mode, group) && fsync(fd) == 0;
    complete = close(fd) == 0 && complete;
    if (complete && rename(temporary, path) == 0) {
        return true;
    }
    (void)unlink(temporary);
    return false;
}

static bool save_backup(const char *path, const char *data, mode_t mode, gid_t group,
                        char backup[PATH_CAPACITY])
{
    for (int number = 0; number < 100; ++number) {
        int written = number == 0 ? snprintf(backup, PATH_CAPACITY, "%s.bak", path)
                                  : snprintf(backup, PATH_CAPACITY, "%s.bak.%d", path, number);
        int fd;
        bool complete;

        if (written < 0 || (size_t)written >= PATH_CAPACITY) {
            return false;
        }
        fd = open(backup, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
        if (fd < 0) {
            if (errno == EEXIST) {
                continue;
            }
            return false;
        }
        complete = write_all(fd, data, strlen(data)) && set_access(fd, mode, group) &&
                   fsync(fd) == 0;
        return close(fd) == 0 && complete;
    }
    return false;
}

/* True when the nearest existing part of directory belongs to this user. */
static bool owns_nearest_directory(const char *directory)
{
    char probe[PATH_CAPACITY];
    struct stat info;

    (void)snprintf(probe, sizeof(probe), "%s", directory);
    while (stat(probe, &info) != 0) {
        char *slash = strrchr(probe, '/');

        if (errno != ENOENT || slash == NULL || slash == probe) {
            return false;
        }
        *slash = '\0';
    }
    return info.st_uid == geteuid();
}

/* Creates the parents of path, owner-only, and returns the directory that will hold it. */
static bool parent_directory(const char *path, bool create, char directory[PATH_CAPACITY])
{
    char *slash;
    int written = snprintf(directory, PATH_CAPACITY, "%s", path);

    if (written < 0 || (size_t)written >= PATH_CAPACITY) {
        return false;
    }
    slash = strrchr(directory, '/');
    if (slash == NULL) {
        (void)snprintf(directory, PATH_CAPACITY, ".");
        return true;
    }
    if (slash == directory) {
        slash[1] = '\0';
        return true;
    }
    *slash = '\0';
    if (create && !owns_nearest_directory(directory)) {
        return false;
    }
    for (char *cursor = directory + 1; create; ++cursor) {
        char saved = *cursor;

        if (saved != '/' && saved != '\0') {
            continue;
        }
        *cursor = '\0';
        if (mkdir(directory, 0700) != 0 && errno != EEXIST) {
            return false;
        }
        *cursor = saved;
        if (saved == '\0') {
            break;
        }
    }
    return true;
}

static bool confirm(FILE *answers, FILE *report, const char *question)
{
    char answer[16];

    (void)fprintf(report, "%s [y/N] ", question);
    (void)fflush(report);
    return fgets(answer, sizeof(answer), answers) != NULL &&
           (answer[0] == 'y' || answer[0] == 'Y');
}

static bool candidate_loads(const struct sn_config_profile *profile, struct old_config *old,
                            const char *fallback, const char *scratch, struct text *output,
                            char *error, size_t error_capacity)
{
    FILE *stream;
    bool written;

    compose(profile, old, fallback, false, output);
    if (output->failed || (stream = fopen(scratch, "w")) == NULL) {
        return false;
    }
    written = fputs(output->data, stream) >= 0;
    written = fclose(stream) == 0 && written;
    return written && profile->loads(scratch, error, error_capacity);
}

/* Accepts every setting the parser takes, retrying those that depend on a later one. */
static bool accept_settings(const struct sn_config_profile *profile, struct old_config *old,
                            const char *fallback, const char *scratch, struct text *output,
                            char *error, size_t error_capacity)
{
    bool progress = true;

    for (size_t index = 0U; index < old->count; ++index) {
        old->settings[index].accepted = false;
    }
    while (progress) {
        progress = false;
        for (size_t index = 0U; index < old->count; ++index) {
            if (old->settings[index].accepted) {
                continue;
            }
            old->settings[index].accepted = true;
            if (candidate_loads(profile, old, fallback, scratch, output, error, error_capacity)) {
                progress = true;
            } else {
                old->settings[index].accepted = false;
            }
        }
    }
    return candidate_loads(profile, old, fallback, scratch, output, error, error_capacity);
}

/* Stores a "key = value" request over any value the file already has. */
static bool assign(const char *assignment, struct old_config *old)
{
    struct setting requested = {0};
    bool commented;
    size_t index = 0U;

    if (!parse_setting(assignment, &commented, requested.key, &requested.value) || commented) {
        return false;
    }
    requested.line = assignment;
    while (index < old->count && strcmp(old->settings[index].key, requested.key) != 0) {
        ++index;
    }
    if (index == SETTING_LIMIT) {
        return false;
    }
    old->settings[index] = requested;
    old->count += index == old->count ? 1U : 0U;
    return true;
}

bool sn_config_update(const char *path, const struct sn_config_profile *profile,
                      const char *assignment, FILE *answers, FILE *report)
{
    char target[PATH_CAPACITY];
    char directory[PATH_CAPACITY];
    char scratch[PATH_CAPACITY];
    char backup[PATH_CAPACITY] = "";
    char error[256] = "";
    struct old_config *old;
    struct text output = {0};
    struct stat info;
    char *original = NULL;
    char *data = NULL;
    char *resolved;
    const char *fallback = "";
    mode_t mode = 0600;
    gid_t group = (gid_t)-1;
    bool exists;
    bool success = false;
    size_t kept = 0U;
    int written;
    int fd;

    if (path == NULL || profile == NULL || report == NULL) {
        return false;
    }
    {
        char names[KEY_CAPACITY];

        if (assignment == NULL && access(path, F_OK) == 0 &&
            profile->loads(path, error, sizeof(error)) &&
            sn_config_missing_options(path, profile, names, sizeof(names)) == 0U) {
            (void)fprintf(report, "%s is up to date.\n", path);
            return true;
        }
    }
    /* A symlinked config keeps its link; the file it points to is rewritten. */
    resolved = realpath(path, NULL);
    exists = resolved != NULL;
    if (!exists && (errno != ENOENT || lstat(path, &info) == 0)) {
        (void)fprintf(report, "%s: cannot read this config file\n", path);
        return false;
    }
    written = snprintf(target, sizeof(target), "%s", exists ? resolved : path);
    free(resolved);
    if (written < 0 || (size_t)written >= sizeof(target) ||
        !parent_directory(target, !exists, directory) || stat(directory, &info) != 0) {
        (void)fprintf(report, "%s: cannot use this config location\n", path);
        return false;
    }
    /* Under sudo this would leave root-owned files in a user's home. */
    if (info.st_uid != geteuid() ||
        (exists && (stat(target, &info) != 0 || info.st_uid != geteuid()))) {
        (void)fprintf(report, "%s: not updated; run as the user who owns it\n", path);
        return false;
    }
    old = calloc(1U, sizeof(*old));
    if (exists) {
        mode = info.st_mode & 0777;
        group = info.st_gid;
        original = read_text(target);
    } else {
        original = strdup(profile->new_file_settings);
    }
    data = original != NULL ? strdup(original) : NULL;
    if (old == NULL || data == NULL || !parse_old(data, profile, old) ||
        (assignment != NULL && !assign(assignment, old))) {
        (void)fprintf(report, "%s: not updated; the file is unreadable or too large\n", path);
        goto done;
    }
    if (old->legacy_acknowledged && !old->acknowledged[0]) {
        (void)fprintf(report,
                      "%s uses an older acknowledgment. The current one covers more:\n%s\n",
                      path, profile->acknowledgments[0]);
        old->acknowledged[0] = answers != NULL &&
            confirm(answers, report, "Add it to the updated file?");
    }
    written = snprintf(scratch, sizeof(scratch), "%s.check.XXXXXX", target);
    if (written < 0 || (size_t)written >= sizeof(scratch) || (fd = mkstemp(scratch)) < 0) {
        (void)fprintf(report, "%s: not updated; cannot write beside it\n", path);
        goto done;
    }
    (void)close(fd);
    success = accept_settings(profile, old, fallback, scratch, &output, error, sizeof(error));
    if (!success) {
        fallback = profile->fallback_settings;
        success = accept_settings(profile, old, fallback, scratch, &output, error,
                                  sizeof(error));
    }
    (void)unlink(scratch);
    compose(profile, old, fallback, true, &output);
    if (!success || output.failed) {
        (void)fprintf(report, "%s: not updated; no valid file could be built: %s\n", path, error);
        success = false;
        goto done;
    }
    success = (!exists || save_backup(target, original, mode, group, backup)) &&
              replace_file(target, output.data, mode, group);
    if (!success) {
        (void)fprintf(report, "%s: not updated; writing failed\n", path);
        goto done;
    }
    for (size_t index = 0U; index < old->count; ++index) {
        kept += old->settings[index].accepted ? 1U : 0U;
    }
    if (!exists) {
        (void)fprintf(report, "Created %s from the example.\n", path);
        if (profile->new_file_note != NULL) {
            (void)fprintf(report, "%s\n", profile->new_file_note);
        }
    } else {
        (void)fprintf(report,
                      "Updated %s, keeping %zu setting%s. Previous file, with your comments: %s\n",
                      path, kept, kept == 1U ? "" : "s", backup);
    }
    for (size_t index = 0U; index < old->count; ++index) {
        if (!old->settings[index].accepted) {
            (void)fprintf(report, "  not carried over: %.200s\n", old->settings[index].line);
        }
    }
    for (size_t index = 0U; index < old->unreadable_count; ++index) {
        (void)fprintf(report, "  not carried over: %.200s\n", old->unreadable[index]);
    }
    for (const char *cursor = fallback; ; ) {
        char line[LINE_CAPACITY];
        char key[KEY_CAPACITY];
        const char *value;
        bool commented;
        bool own = false;

        cursor = next_line(cursor, line);
        if (cursor == NULL || !parse_setting(line, &commented, key, &value)) {
            break;
        }
        for (size_t index = 0U; index < old->count; ++index) {
            own = own || (old->settings[index].accepted &&
                          strcmp(old->settings[index].key, key) == 0);
        }
        if (!own) {
            (void)fprintf(report, "  set so that the file loads: %s\n", line);
        }
    }
done:
    free(output.data);
    free(data);
    free(original);
    free(old);
    return success;
}

static bool mentions(const char *text, const char *wanted)
{
    char line[LINE_CAPACITY];

    while ((text = next_line(text, line)) != NULL) {
        char key[KEY_CAPACITY];
        const char *value;
        bool commented;

        if (parse_setting(trim(line), &commented, key, &value) && strcmp(key, wanted) == 0) {
            return true;
        }
    }
    return false;
}

size_t sn_config_missing_options(const char *path, const struct sn_config_profile *profile,
                                 char *names, size_t names_capacity)
{
    const char *cursor;
    char line[LINE_CAPACITY];
    char *data;
    size_t used = 0U;
    size_t count = 0U;

    if (names != NULL && names_capacity > 0U) {
        names[0] = '\0';
    }
    if (path == NULL || profile == NULL || names == NULL || (data = read_text(path)) == NULL) {
        return 0U;
    }
    cursor = profile->template_text;
    while ((cursor = next_line(cursor, line)) != NULL) {
        char key[KEY_CAPACITY];
        const char *value;
        bool commented;

        if (parse_setting(line, &commented, key, &value) && !mentions(data, key)) {
            int written = snprintf(names + used, names_capacity - used, "%s%s",
                                   count > 0U ? ", " : "", key);

            if (written > 0 && (size_t)written < names_capacity - used) {
                used += (size_t)written;
            }
            ++count;
        }
    }
    free(data);
    return count;
}

void sn_config_prepare(const char *path, bool is_default_path,
                       const struct sn_config_profile *profile)
{
    char error[256] = "";
    char names[128];
    size_t missing;

    if (path == NULL || path[0] == '\0' || !isatty(STDIN_FILENO) || !isatty(STDERR_FILENO)) {
        return;
    }
    if (access(path, F_OK) != 0) {
        if (errno == ENOENT && is_default_path) {
            (void)sn_config_update(path, profile, NULL, stdin, stderr);
        }
        return;
    }
    if (!profile->loads(path, error, sizeof(error))) {
        (void)fprintf(stderr, "%s does not load: %s\n", path, error);
        if (confirm(stdin, stderr,
                    "Update it from the current example? A backup is kept.")) {
            (void)sn_config_update(path, profile, NULL, stdin, stderr);
        }
        return;
    }
    missing = sn_config_missing_options(path, profile, names, sizeof(names));
    if (missing > 0U) {
        (void)fprintf(stderr, "%s lacks %zu current option%s (%s); --update-config adds %s.\n",
                      path, missing, missing == 1U ? "" : "s", names,
                      missing == 1U ? "it" : "them");
    }
}
