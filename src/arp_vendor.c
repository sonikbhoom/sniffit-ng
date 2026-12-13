#include "sniffit_ng/arp_vendor.h"

#include <ctype.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#define VENDOR_ENTRY_LIMIT 131072U
#define VENDOR_NAME_SIZE 128U
#define VENDOR_LINE_SIZE 1024U

struct vendor_entry {
    char prefix[13];
    char name[VENDOR_NAME_SIZE];
};

struct sn_arp_vendor_db {
    struct vendor_entry *entries;
    size_t count;
    size_t capacity;
};

static int compare_entries(const void *left, const void *right)
{
    const struct vendor_entry *first = left;
    const struct vendor_entry *second = right;

    return strcmp(first->prefix, second->prefix);
}

static bool append_entry(struct sn_arp_vendor_db *database, const struct vendor_entry *entry)
{
    if (database->count == VENDOR_ENTRY_LIMIT) {
        return false;
    }
    if (database->count == database->capacity) {
        size_t capacity = database->capacity == 0U ? 256U : database->capacity * 2U;
        struct vendor_entry *entries = realloc(database->entries, capacity * sizeof(*entries));

        if (entries == NULL) {
            return false;
        }
        database->entries = entries;
        database->capacity = capacity;
    }
    database->entries[database->count++] = *entry;
    return true;
}

static bool parse_entry(char *line, struct vendor_entry *entry)
{
    char *separator = strchr(line, '\t');
    size_t prefix_length = 0U;
    size_t name_length = 0U;

    if (line[0] == '#' || separator == NULL) {
        return false;
    }
    for (char *cursor = line; cursor < separator; ++cursor) {
        unsigned char character = (unsigned char)*cursor;

        if (isxdigit(character)) {
            if (prefix_length == sizeof(entry->prefix) - 1U) {
                return false;
            }
            entry->prefix[prefix_length++] = (char)toupper(character);
        } else if (character != ':' && character != '-' && character != '.') {
            return false;
        }
    }
    if (prefix_length < 2U) {
        return false;
    }
    entry->prefix[prefix_length] = '\0';
    ++separator;
    while (*separator == ' ' || *separator == '\t') {
        ++separator;
    }
    while (*separator != '\0' && *separator != '\n' && *separator != '\r' &&
           name_length + 1U < sizeof(entry->name)) {
        unsigned char character = (unsigned char)*separator++;

        entry->name[name_length++] = character >= 32U && character < 127U ? (char)character : '?';
    }
    entry->name[name_length] = '\0';
    return name_length > 0U;
}

struct sn_arp_vendor_db *sn_arp_vendor_load(FILE *stream)
{
    struct sn_arp_vendor_db *database;
    char line[VENDOR_LINE_SIZE];

    if (stream == NULL) {
        return NULL;
    }
    database = calloc(1U, sizeof(*database));
    if (database == NULL) {
        return NULL;
    }
    while (fgets(line, sizeof(line), stream) != NULL) {
        struct vendor_entry entry = {0};

        if (strchr(line, '\n') == NULL && !feof(stream)) {
            int character;

            while ((character = fgetc(stream)) != '\n' && character != EOF) {
            }
            continue;
        }
        if (parse_entry(line, &entry) && !append_entry(database, &entry)) {
            sn_arp_vendor_free(database);
            return NULL;
        }
    }
    if (ferror(stream)) {
        sn_arp_vendor_free(database);
        return NULL;
    }
    if (database->count > 1U) {
        qsort(database->entries, database->count, sizeof(*database->entries), compare_entries);
    }
    return database;
}

const char *sn_arp_vendor_lookup(const struct sn_arp_vendor_db *database, const uint8_t mac[6])
{
    struct vendor_entry key = {0};
    static const char digits[] = "0123456789ABCDEF";

    if (database == NULL || database->count == 0U || mac == NULL || (mac[0] & 2U) != 0U) {
        return NULL;
    }
    for (size_t index = 0U; index < 6U; ++index) {
        key.prefix[index * 2U] = digits[mac[index] >> 4U];
        key.prefix[index * 2U + 1U] = digits[mac[index] & 15U];
    }
    for (size_t length = 12U; length >= 2U; --length) {
        const struct vendor_entry *match;

        key.prefix[length] = '\0';
        match = bsearch(&key, database->entries, database->count,
                        sizeof(*database->entries), compare_entries);
        if (match != NULL) {
            return match->name;
        }
    }
    return NULL;
}

void sn_arp_vendor_free(struct sn_arp_vendor_db *database)
{
    if (database != NULL) {
        free(database->entries);
        free(database);
    }
}