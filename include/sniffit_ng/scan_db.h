#ifndef SNIFFIT_NG_SCAN_DB_H
#define SNIFFIT_NG_SCAN_DB_H

#include "sniffit_ng/capture.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SN_SCAN_DB_PATH_CAPACITY 512U
#define SN_SCAN_DB_HEAD_BYTES 64U
#define SN_SCAN_DB_DEFAULT_RETENTION_DAYS 30U
#define SN_SCAN_DB_DEFAULT_RAW_DAYS 7U
#define SN_SCAN_DB_DEFAULT_MAX_DAY_BYTES (256UL * 1024UL * 1024UL)
#define SN_SCAN_DB_DEFAULT_MAX_INDEX_BYTES (512UL * 1024UL * 1024UL)
#define SN_SCAN_DB_DEFAULT_MAX_PER_SECOND 2000U
/* Above this many sources a shared fingerprint is a common stack, not an identification. */
#define SN_SCAN_DB_MATCH_EVENT_MAX_SOURCES 16U

enum sn_scan_db_source {
    SN_SCAN_DB_LIVE,
    SN_SCAN_DB_REPLAY
};

struct sn_scan_db_options {
    const char *directory;
    const char *interface_name;
    const char *version;
    enum sn_scan_db_source source;
    bool store_packet_head;
    bool local_ipv4_known;
    uint8_t local_ipv4[4];
    unsigned int retention_days;
    unsigned int raw_days;
    unsigned long max_day_bytes;
    unsigned long max_index_bytes;
    unsigned int max_per_second;
};

struct sn_scan_db_stats {
    uint64_t recorded;
    uint64_t ignored_local;
    uint64_t rate_limited;
    uint64_t raw_capped;
    uint64_t index_capped;
    uint64_t fingerprint_changes;
    uint64_t fingerprint_matches;
    uint64_t hop_changes;
    bool failed;
};

struct sn_scan_db;

/* priority_log_path may be empty; falls back to XDG_STATE_HOME or ~/.local/state. */
bool sn_scan_db_resolve_directory(const char *priority_log_path,
                                  char *directory,
                                  size_t capacity,
                                  char *error_buffer,
                                  size_t error_buffer_size);

void sn_scan_db_options_init(struct sn_scan_db_options *options);

struct sn_scan_db *sn_scan_db_open(const struct sn_scan_db_options *options,
                                   char *error_buffer,
                                   size_t error_buffer_size);

/* Returns false once the recorder has failed; capture should continue regardless. */
bool sn_scan_db_observe(struct sn_scan_db *db, const struct sn_capture_packet *packet);

bool sn_scan_db_flush(struct sn_scan_db *db);

const struct sn_scan_db_stats *sn_scan_db_stats(const struct sn_scan_db *db);

const char *sn_scan_db_error(const struct sn_scan_db *db);

bool sn_scan_db_close(struct sn_scan_db *db);

#endif
