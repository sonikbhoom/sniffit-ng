#include "sniffit_ng/detection_log.h"
#include "sniffit_ng/detection_nemesiis.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PATH_CAPACITY 512U
#define COALESCE_CAPACITY 256U
#define COALESCE_SECONDS 60LL

struct request_endpoints {
    int family;
    uint8_t source[16];
    uint8_t destination[16];
    uint16_t source_port;
    uint16_t destination_port;
};

struct coalesce_entry {
    bool active;
    struct request_endpoints endpoints;
    unsigned int evidence;
    int64_t last_seen;
};

struct sn_detection_log {
    FILE *stream;
    char path[PATH_CAPACITY];
    unsigned long size;
    unsigned long max_bytes;
    unsigned int keep;
    int day;
    struct coalesce_entry coalesce[COALESCE_CAPACITY];
};

static void copy_error(char *error, size_t capacity, const char *message)
{
    if (error != NULL && capacity > 0U) {
        (void)snprintf(error, capacity, "%s", message);
    }
}

static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static int utc_day(time_t seconds)
{
    struct tm utc;

    return gmtime_r(&seconds, &utc) != NULL ? utc.tm_yday : -1;
}

static bool rotate(struct sn_detection_log *log)
{
    char from[PATH_CAPACITY + 16U];
    char to[PATH_CAPACITY + 16U];
    int descriptor;

    if (log->stream != NULL && fclose(log->stream) != 0) {
        log->stream = NULL;
        return false;
    }
    log->stream = NULL;
    for (unsigned int index = log->keep; index > 1U; --index) {
        (void)snprintf(from, sizeof(from), "%s.%u", log->path, index - 1U);
        (void)snprintf(to, sizeof(to), "%s.%u", log->path, index);
        if (rename(from, to) != 0 && errno != ENOENT) {
            return false;
        }
    }
    (void)snprintf(to, sizeof(to), "%s.1", log->path);
    if (rename(log->path, to) != 0) {
        return false;
    }
    descriptor = open(log->path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                      S_IRUSR | S_IWUSR);
    if (descriptor < 0) {
        return false;
    }
    log->stream = fdopen(descriptor, "a");
    if (log->stream == NULL) {
        (void)close(descriptor);
        return false;
    }
    log->size = 0UL;
    log->day = -1;
    return true;
}

struct sn_detection_log *sn_detection_log_open(const char *path,
                                                unsigned long max_bytes,
                                                unsigned int keep,
                                                char *error,
                                                size_t error_capacity)
{
    struct sn_detection_log *log;
    struct stat info;
    int descriptor;

    if (path == NULL || path[0] != '/' || strlen(path) >= PATH_CAPACITY) {
        copy_error(error, error_capacity, "detection log must be an absolute path");
        return NULL;
    }
    descriptor = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC,
                      S_IRUSR | S_IWUSR);
    if (descriptor < 0) {
        copy_error(error, error_capacity, strerror(errno));
        return NULL;
    }
    if (fstat(descriptor, &info) != 0 || !S_ISREG(info.st_mode) ||
        info.st_uid != geteuid() || (info.st_mode & (S_IRWXG | S_IRWXO)) != 0U) {
        (void)close(descriptor);
        copy_error(error, error_capacity,
                   "detection log must be a regular file owned by you with no group/other access");
        return NULL;
    }
    log = calloc(1U, sizeof(*log));
    if (log == NULL) {
        (void)close(descriptor);
        copy_error(error, error_capacity, "out of memory opening detection log");
        return NULL;
    }
    log->stream = fdopen(descriptor, "a");
    if (log->stream == NULL) {
        (void)close(descriptor);
        free(log);
        copy_error(error, error_capacity, "cannot open detection log stream");
        return NULL;
    }
    (void)snprintf(log->path, sizeof(log->path), "%s", path);
    log->size = (unsigned long)info.st_size;
    log->max_bytes = max_bytes > 0UL ? max_bytes : SN_DETECTION_LOG_DEFAULT_MAX_BYTES;
    log->keep = keep > 0U ? keep : SN_DETECTION_LOG_DEFAULT_KEEP;
    log->day = info.st_size > 0 ? utc_day(info.st_mtime) : -1;
    return log;
}

static bool same_endpoints(const struct request_endpoints *first,
                           const struct request_endpoints *second)
{
    return first->family == second->family &&
           memcmp(first->source, second->source, sizeof(first->source)) == 0 &&
           memcmp(first->destination, second->destination, sizeof(first->destination)) == 0 &&
           first->source_port == second->source_port &&
           first->destination_port == second->destination_port;
}

static bool coalesce(struct sn_detection_log *log,
                     const struct request_endpoints *endpoints,
                     const struct sn_nemesiis_result *result, int64_t seconds)
{
    struct coalesce_entry *oldest = &log->coalesce[0];

    for (size_t index = 0U; index < COALESCE_CAPACITY; ++index) {
        struct coalesce_entry *entry = &log->coalesce[index];

        if (entry->active && same_endpoints(&entry->endpoints, endpoints) &&
            entry->evidence == result->evidence && seconds >= entry->last_seen &&
            seconds - entry->last_seen < COALESCE_SECONDS) {
            entry->last_seen = seconds;
            return true;
        }
        if (!entry->active || entry->last_seen < oldest->last_seen) {
            oldest = entry;
        }
    }
    memset(oldest, 0, sizeof(*oldest));
    oldest->active = true;
    oldest->endpoints = *endpoints;
    oldest->evidence = result->evidence;
    oldest->last_seen = seconds;
    return false;
}

static bool detect_request(const struct sn_capture_packet *packet,
                           struct request_endpoints *endpoints,
                           struct sn_nemesiis_result *result)
{
    struct sn_packet_view view;
    struct sn_ipv6_packet_view ipv6_view;

    *endpoints = (struct request_endpoints){0};
    if (sn_packet_parse_link_ipv4(packet->data, packet->captured_length,
                                  packet->link_type, &view) == SN_PACKET_OK) {
        if (view.protocol != 6U || view.fragment_offset != 0U ||
            !view.transport_header_present || view.transport == NULL ||
            view.transport_length < 4U) {
            return false;
        }
        *result = sn_nemesiis_detect(&view);
        endpoints->family = AF_INET;
        memcpy(endpoints->source, view.source_ipv4, sizeof(view.source_ipv4));
        memcpy(endpoints->destination, view.destination_ipv4, sizeof(view.destination_ipv4));
        endpoints->source_port = read_be16(view.transport);
        endpoints->destination_port = read_be16(view.transport + 2U);
    } else if (sn_packet_parse_link_ipv6(packet->data, packet->captured_length,
                                         packet->link_type, &ipv6_view) == SN_PACKET_OK) {
        if (ipv6_view.next_header != 6U || !ipv6_view.transport_header_present) {
            return false;
        }
        *result = sn_nemesiis_detect_tcp(ipv6_view.source_port, ipv6_view.destination_port,
                                         ipv6_view.payload, ipv6_view.payload_length);
        endpoints->family = AF_INET6;
        memcpy(endpoints->source, ipv6_view.source_ipv6, sizeof(endpoints->source));
        memcpy(endpoints->destination, ipv6_view.destination_ipv6,
               sizeof(endpoints->destination));
        endpoints->source_port = ipv6_view.source_port;
        endpoints->destination_port = ipv6_view.destination_port;
    } else {
        return false;
    }
    return result->confidence != SN_NEMESIIS_NONE;
}

bool sn_detection_log_observe_nemesiis(struct sn_detection_log *log,
                                       const struct sn_capture_packet *packet)
{
    struct request_endpoints endpoints;
    struct sn_nemesiis_result result;
    struct tm utc;
    char source[INET6_ADDRSTRLEN];
    char destination[INET6_ADDRSTRLEN];
    char stamp[32];
    time_t seconds;
    int written;

    if (log == NULL || packet == NULL || packet->data == NULL) {
        return true;
    }
    if (!detect_request(packet, &endpoints, &result)) {
        return true;
    }
    seconds = (time_t)packet->timestamp.tv_sec;
    if (packet->timestamp.tv_sec < 0 || packet->timestamp.tv_usec < 0 ||
        packet->timestamp.tv_usec > 999999 ||
        gmtime_r(&seconds, &utc) == NULL ||
        inet_ntop(endpoints.family, endpoints.source, source, sizeof(source)) == NULL ||
        inet_ntop(endpoints.family, endpoints.destination, destination,
                  sizeof(destination)) == NULL) {
        return true;
    }
    if (coalesce(log, &endpoints, &result, (int64_t)seconds)) {
        return true;
    }
    written = snprintf(stamp, sizeof(stamp), "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ",
                       utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                       utc.tm_hour, utc.tm_min, utc.tm_sec,
                       (long)(packet->timestamp.tv_usec / 1000));
    if (written < 0 || (size_t)written >= sizeof(stamp)) {
        return true;
    }
    if (log->size > 0UL &&
        (log->size >= log->max_bytes || (log->day >= 0 && log->day != utc_day(seconds))) &&
        !rotate(log)) {
        return false;
    }
    written = fprintf(log->stream,
        "{\"ts\":\"%s\",\"cve\":\"CVE-2026-142748\",\"proto\":\"tcp\","
        "\"src\":\"%s\",\"sport\":%u,\"dst\":\"%s\",\"dport\":%u,"
        "\"confidence\":\"%s\",\"evidence\":%u}\n",
        stamp, source, (unsigned int)endpoints.source_port, destination,
        (unsigned int)endpoints.destination_port,
        sn_nemesiis_confidence_name(result.confidence),
        result.evidence);
    if (written < 0 || fflush(log->stream) != 0) {
        return false;
    }
    log->size += (unsigned long)written;
    log->day = utc_day(seconds);
    return true;
}

bool sn_detection_log_close(struct sn_detection_log *log)
{
    bool ok = true;

    if (log != NULL) {
        if (log->stream != NULL && fclose(log->stream) != 0) {
            ok = false;
        }
        free(log);
    }
    return ok;
}
