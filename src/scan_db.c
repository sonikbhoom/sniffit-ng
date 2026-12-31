#include "sniffit_ng/scan_db.h"

#include "sniffit_ng/packet.h"
#include "sniffit_ng/scan_classify.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SECONDS_PER_DAY 86400LL
#define MICROSECONDS_PER_SECOND 1000000LL
#define COMMIT_BATCH 256U
#define DAY_FILE_PREFIX "scancap-"
#define DAY_FILE_SUFFIX ".sqlite3"
#define DAY_FILE_NAME_LENGTH (sizeof(DAY_FILE_PREFIX) - 1U + 8U + sizeof(DAY_FILE_SUFFIX) - 1U)
#define INDEX_FILE_NAME "scancap-index.sqlite3"
#define SCHEMA_VERSION "1"
#define RECENT_HOPS_LIMIT 16
/* 9999-12-31T23:59:59Z keeps day file names at exactly eight digits. */
#define MAX_TIMESTAMP_SECONDS 253402300799LL
#define DATE_TEXT_CAPACITY 48U

enum statement_id {
    ST_INSERT_OBSERVATION,
    ST_UPSERT_DAILY,
    ST_UPSERT_PORT,
    ST_UPSERT_SOURCE,
    ST_SELECT_SOURCE_FP,
    ST_UPDATE_SOURCE_FP,
    ST_INSERT_SOURCE_FP,
    ST_LATEST_OTHER_FP,
    ST_FP_OTHER_SOURCES,
    ST_RECENT_HOPS,
    ST_UPSERT_HOP,
    ST_INSERT_EVENT,
    ST_UPDATE_SESSION,
    ST_COUNT
};

static const char *const statement_sql[ST_COUNT] = {
    [ST_INSERT_OBSERVATION] =
        "INSERT INTO main.observations(session_id, ts_us, kind, src, dst, protocol, "
        "src_port, dst_port, ttl, initial_ttl, hops, ip_id, df, ip_len, tcp_flags, "
        "tcp_seq, tcp_window, tcp_options, icmp_type, icmp_code, icmp_id, icmp_seq, "
        "quoted_src, quoted_dst, quoted_protocol, quoted_src_port, quoted_dst_port, "
        "payload_len, fp_class, fingerprint, head) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, "
        "?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, "
        "?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31)",
    [ST_UPSERT_DAILY] =
        "INSERT INTO main.source_daily(src, kind, fp_class, fingerprint, packets, first_us, "
        "last_us) VALUES (?1, ?2, ?3, ?4, 1, ?5, ?5) ON CONFLICT(src, kind, fp_class, "
        "fingerprint) DO UPDATE SET packets = packets + 1, first_us = min(first_us, "
        "excluded.first_us), last_us = max(last_us, excluded.last_us)",
    [ST_UPSERT_PORT] =
        "INSERT INTO main.source_ports_daily(src, protocol, dst_port, packets, first_us, "
        "last_us) VALUES (?1, ?2, ?3, 1, ?4, ?4) ON CONFLICT(src, protocol, dst_port) DO "
        "UPDATE SET packets = packets + 1, first_us = min(first_us, excluded.first_us), "
        "last_us = max(last_us, excluded.last_us)",
    [ST_UPSERT_SOURCE] =
        "INSERT INTO idx.sources(src, first_us, last_us, packets, last_day, days_seen) "
        "VALUES (?1, ?2, ?2, 1, ?3, 1) ON CONFLICT(src) DO UPDATE SET packets = packets + 1, "
        "first_us = min(first_us, excluded.first_us), last_us = max(last_us, "
        "excluded.last_us), days_seen = days_seen + (excluded.last_day > last_day), "
        "last_day = max(last_day, excluded.last_day)",
    [ST_SELECT_SOURCE_FP] =
        "SELECT 1 FROM idx.source_fingerprints WHERE src = ?1 AND fp_class = ?2 AND "
        "fingerprint = ?3",
    [ST_UPDATE_SOURCE_FP] =
        "UPDATE idx.source_fingerprints SET packets = packets + 1, first_us = min(first_us, "
        "?4), last_us = max(last_us, ?4) WHERE src = ?1 AND fp_class = ?2 AND "
        "fingerprint = ?3",
    [ST_INSERT_SOURCE_FP] =
        "INSERT INTO idx.source_fingerprints(src, fp_class, fingerprint, first_us, last_us, "
        "packets) VALUES (?1, ?2, ?3, ?4, ?4, 1)",
    [ST_LATEST_OTHER_FP] =
        "SELECT fingerprint FROM idx.source_fingerprints WHERE src = ?1 AND fp_class = ?2 "
        "AND fingerprint <> ?3 ORDER BY last_us DESC LIMIT 1",
    [ST_FP_OTHER_SOURCES] =
        "SELECT src FROM idx.source_fingerprints WHERE fp_class = ?1 AND fingerprint = ?2 "
        "AND src <> ?3 LIMIT ?4",
    [ST_RECENT_HOPS] =
        "SELECT hops FROM idx.source_hops WHERE src = ?1 AND fp_class = ?2 ORDER BY "
        "last_us DESC LIMIT 16",
    [ST_UPSERT_HOP] =
        "INSERT INTO idx.source_hops(src, fp_class, hops, first_us, last_us, packets) "
        "VALUES (?1, ?2, ?3, ?4, ?4, 1) ON CONFLICT(src, fp_class, hops) DO UPDATE SET "
        "packets = packets + 1, first_us = min(first_us, excluded.first_us), last_us = "
        "max(last_us, excluded.last_us)",
    [ST_INSERT_EVENT] =
        "INSERT INTO idx.events(ts_us, event, src, fp_class, fingerprint, detail, "
        "session_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    [ST_UPDATE_SESSION] =
        "UPDATE main.sessions SET ended_us = ?2, recorded = ?3, ignored_local = ?4, "
        "rate_limited = ?5, raw_capped = ?6, index_capped = ?7 WHERE session_id = ?1",
};

static const char day_schema_sql[] =
    "CREATE TABLE IF NOT EXISTS main.meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);"
    "CREATE TABLE IF NOT EXISTS main.sessions(session_id TEXT PRIMARY KEY, source TEXT NOT "
    "NULL, interface TEXT, version TEXT, started_us INTEGER NOT NULL, ended_us INTEGER, "
    "recorded INTEGER NOT NULL DEFAULT 0, ignored_local INTEGER NOT NULL DEFAULT 0, "
    "rate_limited INTEGER NOT NULL DEFAULT 0, raw_capped INTEGER NOT NULL DEFAULT 0, "
    "index_capped INTEGER NOT NULL DEFAULT 0);"
    "CREATE TABLE IF NOT EXISTS main.observations(id INTEGER PRIMARY KEY, session_id TEXT "
    "NOT NULL, ts_us INTEGER NOT NULL, kind TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT "
    "NULL, protocol INTEGER NOT NULL, src_port INTEGER, dst_port INTEGER, ttl INTEGER NOT "
    "NULL, initial_ttl INTEGER NOT NULL, hops INTEGER NOT NULL, ip_id INTEGER NOT NULL, df "
    "INTEGER NOT NULL, ip_len INTEGER NOT NULL, tcp_flags INTEGER, tcp_seq INTEGER, "
    "tcp_window INTEGER, tcp_options TEXT, icmp_type INTEGER, icmp_code INTEGER, icmp_id "
    "INTEGER, icmp_seq INTEGER, quoted_src TEXT, quoted_dst TEXT, quoted_protocol INTEGER, "
    "quoted_src_port INTEGER, quoted_dst_port INTEGER, payload_len INTEGER NOT NULL, "
    "fp_class TEXT NOT NULL, fingerprint TEXT NOT NULL, head BLOB);"
    "CREATE INDEX IF NOT EXISTS main.observations_src_ts ON observations(src, ts_us);"
    "CREATE TABLE IF NOT EXISTS main.source_daily(src TEXT NOT NULL, kind TEXT NOT NULL, "
    "fp_class TEXT NOT NULL, fingerprint TEXT NOT NULL, packets INTEGER NOT NULL, first_us "
    "INTEGER NOT NULL, last_us INTEGER NOT NULL, PRIMARY KEY(src, kind, fp_class, "
    "fingerprint));"
    "CREATE TABLE IF NOT EXISTS main.source_ports_daily(src TEXT NOT NULL, protocol INTEGER "
    "NOT NULL, dst_port INTEGER NOT NULL, packets INTEGER NOT NULL, first_us INTEGER NOT "
    "NULL, last_us INTEGER NOT NULL, PRIMARY KEY(src, protocol, dst_port));";

static const char index_schema_sql[] =
    "CREATE TABLE IF NOT EXISTS idx.meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);"
    "CREATE TABLE IF NOT EXISTS idx.sources(src TEXT PRIMARY KEY, first_us INTEGER NOT "
    "NULL, last_us INTEGER NOT NULL, packets INTEGER NOT NULL, last_day TEXT NOT NULL, "
    "days_seen INTEGER NOT NULL);"
    "CREATE TABLE IF NOT EXISTS idx.source_fingerprints(src TEXT NOT NULL, fp_class TEXT "
    "NOT NULL, fingerprint TEXT NOT NULL, first_us INTEGER NOT NULL, last_us INTEGER NOT "
    "NULL, packets INTEGER NOT NULL, PRIMARY KEY(src, fp_class, fingerprint));"
    "CREATE INDEX IF NOT EXISTS idx.source_fingerprints_fp ON source_fingerprints(fp_class, "
    "fingerprint);"
    "CREATE TABLE IF NOT EXISTS idx.source_hops(src TEXT NOT NULL, fp_class TEXT NOT NULL, "
    "hops INTEGER NOT NULL, first_us INTEGER NOT NULL, last_us INTEGER NOT NULL, packets "
    "INTEGER NOT NULL, PRIMARY KEY(src, fp_class, hops));"
    "CREATE TABLE IF NOT EXISTS idx.events(id INTEGER PRIMARY KEY, ts_us INTEGER NOT NULL, "
    "event TEXT NOT NULL, src TEXT NOT NULL, fp_class TEXT NOT NULL, fingerprint TEXT NOT "
    "NULL, detail TEXT NOT NULL, session_id TEXT NOT NULL);"
    "CREATE INDEX IF NOT EXISTS idx.events_ts ON events(ts_us);";

struct sn_scan_db {
    sqlite3 *db;
    sqlite3_stmt *statements[ST_COUNT];
    struct sn_scan_db_options options;
    char directory[SN_SCAN_DB_PATH_CAPACITY];
    char interface_name[64];
    char version[32];
    int directory_fd;
    long long current_day;
    char day_text[DATE_TEXT_CAPACITY];
    char session_id[33];
    long long session_started_us;
    long long last_timestamp_us;
    bool in_transaction;
    long long transaction_second;
    unsigned int pending;
    bool raw_capped;
    bool index_full;
    long long rate_second;
    unsigned int rate_count;
    struct sn_scan_db_stats stats;
    char error[256];
};

static void copy_error(char *buffer, size_t capacity, const char *message)
{
    if (buffer != NULL && capacity > 0U) {
        (void)snprintf(buffer, capacity, "%s", message);
    }
}

static bool fail(struct sn_scan_db *db, const char *context)
{
    const char *detail = db->db != NULL ? sqlite3_errmsg(db->db) : "";

    (void)snprintf(db->error, sizeof(db->error), "%s%s%s", context,
                   detail[0] != '\0' ? ": " : "", detail);
    if (db->in_transaction && db->db != NULL) {
        (void)sqlite3_exec(db->db, "ROLLBACK", NULL, NULL, NULL);
    }
    db->in_transaction = false;
    db->pending = 0U;
    db->stats.failed = true;
    return false;
}

void sn_scan_db_options_init(struct sn_scan_db_options *options)
{
    if (options != NULL) {
        *options = (struct sn_scan_db_options){
            .source = SN_SCAN_DB_LIVE,
            .retention_days = SN_SCAN_DB_DEFAULT_RETENTION_DAYS,
            .raw_days = SN_SCAN_DB_DEFAULT_RAW_DAYS,
            .max_day_bytes = SN_SCAN_DB_DEFAULT_MAX_DAY_BYTES,
            .max_index_bytes = SN_SCAN_DB_DEFAULT_MAX_INDEX_BYTES,
            .max_per_second = SN_SCAN_DB_DEFAULT_MAX_PER_SECOND,
        };
    }
}

bool sn_scan_db_resolve_directory(const char *priority_log_path,
                                  char *directory,
                                  size_t capacity,
                                  char *error_buffer,
                                  size_t error_buffer_size)
{
    int written;

    if (directory == NULL || capacity == 0U) {
        copy_error(error_buffer, error_buffer_size, "missing scan database directory buffer");
        return false;
    }
    if (priority_log_path != NULL && priority_log_path[0] == '/') {
        const char *slash = strrchr(priority_log_path, '/');
        int parent_length = (int)(slash - priority_log_path);

        written = snprintf(directory, capacity, "%.*s/scancap", parent_length,
                           priority_log_path);
    } else {
        const char *state = getenv("XDG_STATE_HOME");
        const char *home = getenv("HOME");

        if (state != NULL && state[0] == '/') {
            written = snprintf(directory, capacity, "%s/sniffit-ng/scancap", state);
        } else if (home != NULL && home[0] == '/') {
            written = snprintf(directory, capacity, "%s/.local/state/sniffit-ng/scancap", home);
        } else {
            copy_error(error_buffer, error_buffer_size,
                       "no priority_log, XDG_STATE_HOME, or HOME for the scan database");
            return false;
        }
    }
    if (written < 0 || (size_t)written >= capacity) {
        copy_error(error_buffer, error_buffer_size, "scan database directory path is too long");
        return false;
    }
    return true;
}

static bool open_private_directory(struct sn_scan_db *db, char *error_buffer,
                                   size_t error_buffer_size)
{
    char path[SN_SCAN_DB_PATH_CAPACITY];
    struct stat info;

    (void)snprintf(path, sizeof(path), "%s", db->directory);
    for (char *cursor = path + 1; *cursor != '\0'; ++cursor) {
        if (*cursor == '/') {
            *cursor = '\0';
            if (mkdir(path, S_IRWXU) != 0 && errno != EEXIST) {
                copy_error(error_buffer, error_buffer_size, strerror(errno));
                return false;
            }
            *cursor = '/';
        }
    }
    if (mkdir(path, S_IRWXU) != 0 && errno != EEXIST) {
        copy_error(error_buffer, error_buffer_size, strerror(errno));
        return false;
    }
    db->directory_fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (db->directory_fd < 0) {
        copy_error(error_buffer, error_buffer_size, strerror(errno));
        return false;
    }
    if (fstat(db->directory_fd, &info) != 0 || !S_ISDIR(info.st_mode) ||
        info.st_uid != geteuid() || (info.st_mode & (S_IRWXG | S_IRWXO)) != 0U) {
        copy_error(error_buffer, error_buffer_size,
                   "scan database directory must be owned by you with no group/other access");
        return false;
    }
    return true;
}

static bool ensure_private_file(struct sn_scan_db *db, const char *name)
{
    struct stat info;
    int descriptor = openat(db->directory_fd, name,
                            O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, S_IRUSR | S_IWUSR);

    if (descriptor < 0) {
        (void)snprintf(db->error, sizeof(db->error), "cannot create %s: %s", name,
                       strerror(errno));
        return false;
    }
    if (fstat(descriptor, &info) != 0 || !S_ISREG(info.st_mode) ||
        info.st_uid != geteuid() || (info.st_mode & (S_IRWXG | S_IRWXO)) != 0U) {
        (void)close(descriptor);
        (void)snprintf(db->error, sizeof(db->error),
                       "%s must be a regular file owned by you with no group/other access",
                       name);
        return false;
    }
    (void)close(descriptor);
    return true;
}

static bool day_from_file_name(const char *name, long long *day)
{
    struct tm date = {0};
    time_t seconds;
    int value = 0;

    if (strlen(name) != DAY_FILE_NAME_LENGTH ||
        strncmp(name, DAY_FILE_PREFIX, sizeof(DAY_FILE_PREFIX) - 1U) != 0 ||
        strcmp(name + sizeof(DAY_FILE_PREFIX) - 1U + 8U, DAY_FILE_SUFFIX) != 0) {
        return false;
    }
    for (size_t index = 0U; index < 8U; ++index) {
        char digit = name[sizeof(DAY_FILE_PREFIX) - 1U + index];

        if (digit < '0' || digit > '9') {
            return false;
        }
        value = value * 10 + (digit - '0');
    }
    date.tm_year = value / 10000 - 1900;
    date.tm_mon = (value / 100) % 100 - 1;
    date.tm_mday = value % 100;
    seconds = timegm(&date);
    if (seconds == (time_t)-1 || date.tm_mday != value % 100) {
        return false;
    }
    *day = (long long)seconds / SECONDS_PER_DAY;
    return true;
}

static void day_file_name(long long day, char *name, size_t capacity)
{
    time_t seconds = (time_t)(day * SECONDS_PER_DAY);
    struct tm date;

    (void)gmtime_r(&seconds, &date);
    (void)snprintf(name, capacity, DAY_FILE_PREFIX "%04d%02d%02d" DAY_FILE_SUFFIX,
                   date.tm_year + 1900, date.tm_mon + 1, date.tm_mday);
}

static bool exec_sql(struct sn_scan_db *db, const char *sql, const char *context)
{
    if (sqlite3_exec(db->db, sql, NULL, NULL, NULL) != SQLITE_OK) {
        return fail(db, context);
    }
    return true;
}

static bool database_bytes(sqlite3 *handle, const char *schema, long long *bytes)
{
    char sql[64];
    sqlite3_stmt *statement = NULL;
    long long pages = 0;
    long long page_size = 0;
    bool ok = true;

    for (int pass = 0; pass < 2 && ok; ++pass) {
        (void)snprintf(sql, sizeof(sql), "PRAGMA %s.%s", schema,
                       pass == 0 ? "page_count" : "page_size");
        ok = sqlite3_prepare_v2(handle, sql, -1, &statement, NULL) == SQLITE_OK &&
             sqlite3_step(statement) == SQLITE_ROW;
        if (ok) {
            if (pass == 0) {
                pages = sqlite3_column_int64(statement, 0);
            } else {
                page_size = sqlite3_column_int64(statement, 0);
            }
        }
        (void)sqlite3_finalize(statement);
        statement = NULL;
    }
    *bytes = pages * page_size;
    return ok;
}

static bool check_limits(struct sn_scan_db *db)
{
    long long day_bytes = 0;
    long long index_bytes = 0;

    if (!database_bytes(db->db, "main", &day_bytes) ||
        !database_bytes(db->db, "idx", &index_bytes)) {
        return fail(db, "cannot read scan database size");
    }
    if (!db->raw_capped && day_bytes >= (long long)db->options.max_day_bytes) {
        db->raw_capped = true;
        if (!exec_sql(db, "INSERT OR REPLACE INTO main.meta VALUES('raw_capped', '1')",
                      "cannot mark raw cap")) {
            return false;
        }
    }
    db->index_full = index_bytes >= (long long)db->options.max_index_bytes;
    return true;
}

static bool index_capped(const struct sn_scan_db *db)
{
    return db->index_full;
}

static bool update_session(struct sn_scan_db *db)
{
    sqlite3_stmt *statement = db->statements[ST_UPDATE_SESSION];
    int result;

    (void)sqlite3_bind_text(statement, 1, db->session_id, -1, SQLITE_STATIC);
    (void)sqlite3_bind_int64(statement, 2, db->last_timestamp_us);
    (void)sqlite3_bind_int64(statement, 3, (sqlite3_int64)db->stats.recorded);
    (void)sqlite3_bind_int64(statement, 4, (sqlite3_int64)db->stats.ignored_local);
    (void)sqlite3_bind_int64(statement, 5, (sqlite3_int64)db->stats.rate_limited);
    (void)sqlite3_bind_int64(statement, 6, (sqlite3_int64)db->stats.raw_capped);
    (void)sqlite3_bind_int64(statement, 7, (sqlite3_int64)db->stats.index_capped);
    result = sqlite3_step(statement);
    (void)sqlite3_reset(statement);
    (void)sqlite3_clear_bindings(statement);
    return result == SQLITE_DONE || fail(db, "cannot update scan session");
}

static bool commit(struct sn_scan_db *db)
{
    if (!db->in_transaction) {
        return true;
    }
    if (!update_session(db)) {
        return false;
    }
    if (sqlite3_exec(db->db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
        return fail(db, "cannot commit scan database");
    }
    db->in_transaction = false;
    db->pending = 0U;
    return check_limits(db);
}

static bool begin(struct sn_scan_db *db, long long second)
{
    if (db->in_transaction) {
        return true;
    }
    if (sqlite3_exec(db->db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) {
        return fail(db, "cannot begin scan database transaction");
    }
    db->in_transaction = true;
    db->transaction_second = second;
    return true;
}

static void close_day(struct sn_scan_db *db)
{
    for (size_t index = 0U; index < ST_COUNT; ++index) {
        (void)sqlite3_finalize(db->statements[index]);
        db->statements[index] = NULL;
    }
    if (db->db != NULL) {
        (void)sqlite3_close(db->db);
        db->db = NULL;
    }
    db->current_day = LLONG_MIN;
}

static void strip_raw_rows(struct sn_scan_db *db, const char *name)
{
    char path[SN_SCAN_DB_PATH_CAPACITY + DATE_TEXT_CAPACITY + 1U];
    sqlite3 *old = NULL;

    (void)snprintf(path, sizeof(path), "%s/%s", db->directory, name);
    if (sqlite3_open_v2(path, &old, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW,
                        NULL) == SQLITE_OK) {
        (void)sqlite3_busy_timeout(old, 1000);
        (void)sqlite3_exec(old,
                           "BEGIN IMMEDIATE;"
                           "DELETE FROM observations WHERE NOT EXISTS (SELECT 1 FROM meta "
                           "WHERE key = 'raw_pruned');"
                           "INSERT OR REPLACE INTO meta VALUES('raw_pruned', '1');"
                           "COMMIT;"
                           "PRAGMA incremental_vacuum;",
                           NULL, NULL, NULL);
    }
    (void)sqlite3_close(old);
}

static bool unlink_day_sidecar(struct sn_scan_db *db,
                               int directory_fd,
                               const char *day_name,
                               const char *suffix)
{
    size_t capacity = strlen(day_name) + strlen(suffix) + 1U;
    char *sidecar = malloc(capacity);

    if (sidecar == NULL) {
        return fail(db, "out of memory pruning scan database sidecars");
    }
    (void)snprintf(sidecar, capacity, "%s%s", day_name, suffix);
    (void)unlinkat(directory_fd, sidecar, 0);
    free(sidecar);
    return true;
}

static bool prune(struct sn_scan_db *db)
{
    long long keep_from_day = db->current_day - (long long)db->options.retention_days + 1LL;
    long long raw_from_day = db->current_day - (long long)db->options.raw_days + 1LL;
    long long cutoff_us = keep_from_day * SECONDS_PER_DAY * MICROSECONDS_PER_SECOND;
    static const char *const index_tables[] = {
        "DELETE FROM idx.sources WHERE last_us < ?1",
        "DELETE FROM idx.source_fingerprints WHERE last_us < ?1",
        "DELETE FROM idx.source_hops WHERE last_us < ?1",
        "DELETE FROM idx.events WHERE ts_us < ?1",
    };
    int scan_fd;
    DIR *directory;
    struct dirent *entry;

    for (size_t index = 0U; index < sizeof(index_tables) / sizeof(index_tables[0]); ++index) {
        sqlite3_stmt *statement = NULL;
        int result;

        if (sqlite3_prepare_v2(db->db, index_tables[index], -1, &statement, NULL) != SQLITE_OK) {
            return fail(db, "cannot prepare scan index retention");
        }
        (void)sqlite3_bind_int64(statement, 1, cutoff_us);
        result = sqlite3_step(statement);
        (void)sqlite3_finalize(statement);
        if (result != SQLITE_DONE) {
            return fail(db, "cannot apply scan index retention");
        }
    }

    scan_fd = dup(db->directory_fd);
    if (scan_fd < 0 || (directory = fdopendir(scan_fd)) == NULL) {
        if (scan_fd >= 0) {
            (void)close(scan_fd);
        }
        (void)snprintf(db->error, sizeof(db->error), "cannot list scan database directory");
        db->stats.failed = true;
        return false;
    }
    /* dup() shares the read offset, so a previous listing left it at the end. */
    rewinddir(directory);
    while ((entry = readdir(directory)) != NULL) {
        long long day;

        if (!day_from_file_name(entry->d_name, &day) || day == db->current_day) {
            continue;
        }
        if (day < keep_from_day) {
            (void)unlinkat(db->directory_fd, entry->d_name, 0);
            if (!unlink_day_sidecar(db, db->directory_fd, entry->d_name, "-wal") ||
                !unlink_day_sidecar(db, db->directory_fd, entry->d_name, "-shm")) {
                (void)closedir(directory);
                return false;
            }
        } else if (day < raw_from_day) {
            strip_raw_rows(db, entry->d_name);
        }
    }
    (void)closedir(directory);
    return true;
}

static bool open_day(struct sn_scan_db *db, long long day)
{
    char name[DATE_TEXT_CAPACITY];
    char path[SN_SCAN_DB_PATH_CAPACITY + DATE_TEXT_CAPACITY + 1U];
    char index_path[SN_SCAN_DB_PATH_CAPACITY + DATE_TEXT_CAPACITY + 1U];
    sqlite3_stmt *statement = NULL;
    time_t seconds = (time_t)(day * SECONDS_PER_DAY);
    struct tm date;
    int result;

    day_file_name(day, name, sizeof(name));
    if (!ensure_private_file(db, name) || !ensure_private_file(db, INDEX_FILE_NAME)) {
        db->stats.failed = true;
        return false;
    }
    (void)snprintf(path, sizeof(path), "%s/%s", db->directory, name);
    (void)snprintf(index_path, sizeof(index_path), "%s/%s", db->directory, INDEX_FILE_NAME);
    if (sqlite3_open_v2(path, &db->db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW,
                        NULL) != SQLITE_OK) {
        return fail(db, "cannot open scan day database");
    }
    (void)sqlite3_db_config(db->db, SQLITE_DBCONFIG_DEFENSIVE, 1, NULL);
    (void)sqlite3_db_config(db->db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, NULL);
    (void)sqlite3_busy_timeout(db->db, 1000);
    if (sqlite3_prepare_v2(db->db, "ATTACH DATABASE ?1 AS idx", -1, &statement,
                           NULL) != SQLITE_OK) {
        return fail(db, "cannot prepare scan index attach");
    }
    (void)sqlite3_bind_text(statement, 1, index_path, -1, SQLITE_TRANSIENT);
    result = sqlite3_step(statement);
    (void)sqlite3_finalize(statement);
    if (result != SQLITE_DONE) {
        return fail(db, "cannot attach scan index database");
    }
    if (!exec_sql(db,
                  "PRAGMA main.auto_vacuum = INCREMENTAL;"
                  "PRAGMA main.journal_mode = WAL; PRAGMA idx.journal_mode = WAL;"
                  "PRAGMA main.synchronous = NORMAL; PRAGMA idx.synchronous = NORMAL;",
                  "cannot configure scan database") ||
        !exec_sql(db, day_schema_sql, "cannot create scan day schema") ||
        !exec_sql(db, index_schema_sql, "cannot create scan index schema") ||
        !exec_sql(db,
                  "INSERT OR IGNORE INTO main.meta VALUES('schema_version', '" SCHEMA_VERSION "');"
                  "INSERT OR IGNORE INTO idx.meta VALUES('schema_version', '" SCHEMA_VERSION "');",
                  "cannot write scan schema version")) {
        return false;
    }
    (void)gmtime_r(&seconds, &date);
    (void)snprintf(db->day_text, sizeof(db->day_text), "%04d-%02d-%02d",
                   date.tm_year + 1900, date.tm_mon + 1, date.tm_mday);
    if (sqlite3_prepare_v2(db->db,
                           "INSERT OR IGNORE INTO main.meta VALUES('day', ?1)", -1,
                           &statement, NULL) != SQLITE_OK) {
        return fail(db, "cannot prepare scan day metadata");
    }
    (void)sqlite3_bind_text(statement, 1, db->day_text, -1, SQLITE_STATIC);
    result = sqlite3_step(statement);
    (void)sqlite3_finalize(statement);
    if (result != SQLITE_DONE) {
        return fail(db, "cannot write scan day metadata");
    }
    if (sqlite3_prepare_v2(db->db,
                           "INSERT OR IGNORE INTO main.sessions(session_id, source, interface, "
                           "version, started_us) VALUES (?1, ?2, ?3, ?4, ?5)",
                           -1, &statement, NULL) != SQLITE_OK) {
        return fail(db, "cannot prepare scan session");
    }
    (void)sqlite3_bind_text(statement, 1, db->session_id, -1, SQLITE_STATIC);
    (void)sqlite3_bind_text(statement, 2,
                            db->options.source == SN_SCAN_DB_LIVE ? "live" : "replay", -1,
                            SQLITE_STATIC);
    (void)sqlite3_bind_text(statement, 3, db->interface_name, -1, SQLITE_STATIC);
    (void)sqlite3_bind_text(statement, 4, db->version, -1, SQLITE_STATIC);
    (void)sqlite3_bind_int64(statement, 5, db->session_started_us);
    result = sqlite3_step(statement);
    (void)sqlite3_finalize(statement);
    if (result != SQLITE_DONE) {
        return fail(db, "cannot write scan session");
    }
    for (size_t index = 0U; index < ST_COUNT; ++index) {
        if (sqlite3_prepare_v3(db->db, statement_sql[index], -1, SQLITE_PREPARE_PERSISTENT,
                               &db->statements[index], NULL) != SQLITE_OK) {
            return fail(db, "cannot prepare scan database statement");
        }
    }
    db->current_day = day;
    db->raw_capped = false;
    return check_limits(db) && prune(db);
}

static bool generate_session_id(char *output, size_t capacity)
{
    unsigned char random_bytes[16];

    if (capacity < sizeof(random_bytes) * 2U + 1U ||
        getrandom(random_bytes, sizeof(random_bytes), 0) != (ssize_t)sizeof(random_bytes)) {
        return false;
    }
    for (size_t index = 0U; index < sizeof(random_bytes); ++index) {
        (void)snprintf(output + index * 2U, 3U, "%02x", random_bytes[index]);
    }
    return true;
}

struct sn_scan_db *sn_scan_db_open(const struct sn_scan_db_options *options,
                                   char *error_buffer,
                                   size_t error_buffer_size)
{
    struct sn_scan_db *db;
    struct timespec now;

    if (options == NULL || options->directory == NULL || options->directory[0] != '/' ||
        strlen(options->directory) >= SN_SCAN_DB_PATH_CAPACITY ||
        options->retention_days == 0U || options->raw_days == 0U ||
        options->raw_days > options->retention_days || options->max_day_bytes == 0UL) {
        copy_error(error_buffer, error_buffer_size, "invalid scan database options");
        return NULL;
    }
    db = calloc(1U, sizeof(*db));
    if (db == NULL) {
        copy_error(error_buffer, error_buffer_size, "out of memory opening scan database");
        return NULL;
    }
    db->options = *options;
    db->directory_fd = -1;
    db->current_day = LLONG_MIN;
    db->rate_second = LLONG_MIN;
    (void)snprintf(db->directory, sizeof(db->directory), "%s", options->directory);
    (void)snprintf(db->interface_name, sizeof(db->interface_name), "%s",
                   options->interface_name != NULL ? options->interface_name : "");
    (void)snprintf(db->version, sizeof(db->version), "%s",
                   options->version != NULL ? options->version : "");
    db->options.directory = db->directory;
    db->options.interface_name = db->interface_name;
    db->options.version = db->version;
    if (db->options.max_per_second == 0U) {
        db->options.max_per_second = SN_SCAN_DB_DEFAULT_MAX_PER_SECOND;
    }
    if (db->options.max_index_bytes == 0UL) {
        db->options.max_index_bytes = SN_SCAN_DB_DEFAULT_MAX_INDEX_BYTES;
    }
    if (!generate_session_id(db->session_id, sizeof(db->session_id)) ||
        clock_gettime(CLOCK_REALTIME, &now) != 0) {
        copy_error(error_buffer, error_buffer_size, "cannot create scan session ID");
        free(db);
        return NULL;
    }
    db->session_started_us = (long long)now.tv_sec * MICROSECONDS_PER_SECOND +
                             (long long)now.tv_nsec / 1000LL;
    db->last_timestamp_us = db->session_started_us;
    if (!open_private_directory(db, error_buffer, error_buffer_size)) {
        if (db->directory_fd >= 0) {
            (void)close(db->directory_fd);
        }
        free(db);
        return NULL;
    }
    if (db->options.source == SN_SCAN_DB_LIVE &&
        !open_day(db, (long long)now.tv_sec / SECONDS_PER_DAY)) {
        copy_error(error_buffer, error_buffer_size, db->error);
        close_day(db);
        (void)close(db->directory_fd);
        free(db);
        return NULL;
    }
    return db;
}

static void format_ipv4(const uint8_t address[4], char *output, size_t capacity)
{
    (void)snprintf(output, capacity, "%u.%u.%u.%u", address[0], address[1], address[2],
                   address[3]);
}

static bool step_done(struct sn_scan_db *db, enum statement_id id, const char *context)
{
    sqlite3_stmt *statement = db->statements[id];
    int result = sqlite3_step(statement);

    (void)sqlite3_reset(statement);
    (void)sqlite3_clear_bindings(statement);
    return result == SQLITE_DONE || fail(db, context);
}

static void bind_optional_int(sqlite3_stmt *statement, int index, bool present, long long value)
{
    if (present) {
        (void)sqlite3_bind_int64(statement, index, value);
    } else {
        (void)sqlite3_bind_null(statement, index);
    }
}

static bool insert_observation(struct sn_scan_db *db,
                               const struct sn_scan_observation *scan,
                               const struct sn_packet_view *view,
                               const char *source,
                               const char *destination,
                               long long timestamp_us)
{
    sqlite3_stmt *statement = db->statements[ST_INSERT_OBSERVATION];
    bool tcp = scan->protocol == 6U;
    bool udp = scan->protocol == 17U;
    bool icmp = scan->protocol == 1U;
    char quoted_source[16];
    char quoted_destination[16];

    (void)sqlite3_bind_text(statement, 1, db->session_id, -1, SQLITE_STATIC);
    (void)sqlite3_bind_int64(statement, 2, timestamp_us);
    (void)sqlite3_bind_text(statement, 3, sn_scan_kind_name(scan->kind), -1, SQLITE_STATIC);
    (void)sqlite3_bind_text(statement, 4, source, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_text(statement, 5, destination, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_int(statement, 6, scan->protocol);
    bind_optional_int(statement, 7, tcp || udp, scan->source_port);
    bind_optional_int(statement, 8, tcp || udp, scan->destination_port);
    (void)sqlite3_bind_int(statement, 9, scan->ttl);
    (void)sqlite3_bind_int(statement, 10, scan->initial_ttl);
    (void)sqlite3_bind_int(statement, 11, scan->hop_distance);
    (void)sqlite3_bind_int(statement, 12, scan->ip_id);
    (void)sqlite3_bind_int(statement, 13, scan->dont_fragment ? 1 : 0);
    (void)sqlite3_bind_int(statement, 14, scan->ip_total_length);
    bind_optional_int(statement, 15, tcp, scan->tcp_flags);
    bind_optional_int(statement, 16, tcp, scan->tcp_sequence);
    bind_optional_int(statement, 17, tcp, scan->tcp_window);
    if (tcp) {
        (void)sqlite3_bind_text(statement, 18, scan->tcp_options, -1, SQLITE_TRANSIENT);
    } else {
        (void)sqlite3_bind_null(statement, 18);
    }
    bind_optional_int(statement, 19, icmp, scan->icmp_type);
    bind_optional_int(statement, 20, icmp, scan->icmp_code);
    bind_optional_int(statement, 21, icmp && !scan->quoted.present, scan->icmp_identifier);
    bind_optional_int(statement, 22, icmp && !scan->quoted.present, scan->icmp_sequence);
    if (scan->quoted.present) {
        format_ipv4(scan->quoted.source_ipv4, quoted_source, sizeof(quoted_source));
        format_ipv4(scan->quoted.destination_ipv4, quoted_destination,
                    sizeof(quoted_destination));
        (void)sqlite3_bind_text(statement, 23, quoted_source, -1, SQLITE_TRANSIENT);
        (void)sqlite3_bind_text(statement, 24, quoted_destination, -1, SQLITE_TRANSIENT);
    } else {
        (void)sqlite3_bind_null(statement, 23);
        (void)sqlite3_bind_null(statement, 24);
    }
    bind_optional_int(statement, 25, scan->quoted.present, scan->quoted.protocol);
    bind_optional_int(statement, 26, scan->quoted.ports_present, scan->quoted.source_port);
    bind_optional_int(statement, 27, scan->quoted.ports_present, scan->quoted.destination_port);
    (void)sqlite3_bind_int64(statement, 28, (sqlite3_int64)scan->payload_length);
    (void)sqlite3_bind_text(statement, 29, scan->fingerprint_class, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_text(statement, 30, scan->fingerprint, -1, SQLITE_TRANSIENT);
    if (db->options.store_packet_head) {
        size_t head_length = view->ipv4_packet_length < SN_SCAN_DB_HEAD_BYTES ?
            view->ipv4_packet_length : SN_SCAN_DB_HEAD_BYTES;

        (void)sqlite3_bind_blob(statement, 31, view->ipv4_packet, (int)head_length,
                                SQLITE_TRANSIENT);
    } else {
        (void)sqlite3_bind_null(statement, 31);
    }
    return step_done(db, ST_INSERT_OBSERVATION, "cannot insert scan observation");
}

static bool insert_event(struct sn_scan_db *db, long long timestamp_us, const char *event,
                         const char *source, const struct sn_scan_observation *scan,
                         const char *detail)
{
    sqlite3_stmt *statement = db->statements[ST_INSERT_EVENT];

    (void)sqlite3_bind_int64(statement, 1, timestamp_us);
    (void)sqlite3_bind_text(statement, 2, event, -1, SQLITE_STATIC);
    (void)sqlite3_bind_text(statement, 3, source, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_text(statement, 4, scan->fingerprint_class, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_text(statement, 5, scan->fingerprint, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_text(statement, 6, detail, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_text(statement, 7, db->session_id, -1, SQLITE_STATIC);
    return step_done(db, ST_INSERT_EVENT, "cannot insert scan event");
}

static void bind_source_fp(sqlite3_stmt *statement, const char *source,
                           const struct sn_scan_observation *scan)
{
    (void)sqlite3_bind_text(statement, 1, source, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_text(statement, 2, scan->fingerprint_class, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_text(statement, 3, scan->fingerprint, -1, SQLITE_TRANSIENT);
}

static bool correlate_fingerprint(struct sn_scan_db *db, const char *source,
                                  const struct sn_scan_observation *scan,
                                  long long timestamp_us)
{
    sqlite3_stmt *statement = db->statements[ST_SELECT_SOURCE_FP];
    char detail[SN_SCAN_FINGERPRINT_CAPACITY + 64U];
    char first_other[16] = "";
    unsigned int other_sources = 0U;
    bool known;
    int result;

    bind_source_fp(statement, source, scan);
    result = sqlite3_step(statement);
    (void)sqlite3_reset(statement);
    (void)sqlite3_clear_bindings(statement);
    if (result != SQLITE_ROW && result != SQLITE_DONE) {
        return fail(db, "cannot query source fingerprint");
    }
    known = result == SQLITE_ROW;
    if (known) {
        statement = db->statements[ST_UPDATE_SOURCE_FP];
        bind_source_fp(statement, source, scan);
        (void)sqlite3_bind_int64(statement, 4, timestamp_us);
        return step_done(db, ST_UPDATE_SOURCE_FP, "cannot update source fingerprint");
    }

    statement = db->statements[ST_LATEST_OTHER_FP];
    bind_source_fp(statement, source, scan);
    result = sqlite3_step(statement);
    if (result == SQLITE_ROW) {
        (void)snprintf(detail, sizeof(detail), "previous=%s",
                       (const char *)sqlite3_column_text(statement, 0));
    }
    (void)sqlite3_reset(statement);
    (void)sqlite3_clear_bindings(statement);
    if (result != SQLITE_ROW && result != SQLITE_DONE) {
        return fail(db, "cannot query previous fingerprint");
    }
    if (result == SQLITE_ROW) {
        ++db->stats.fingerprint_changes;
        if (!insert_event(db, timestamp_us, "fingerprint_change", source, scan, detail)) {
            return false;
        }
    }

    statement = db->statements[ST_FP_OTHER_SOURCES];
    (void)sqlite3_bind_text(statement, 1, scan->fingerprint_class, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_text(statement, 2, scan->fingerprint, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_text(statement, 3, source, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_int(statement, 4, (int)SN_SCAN_DB_MATCH_EVENT_MAX_SOURCES);
    while ((result = sqlite3_step(statement)) == SQLITE_ROW) {
        if (other_sources == 0U) {
            (void)snprintf(first_other, sizeof(first_other), "%s",
                           (const char *)sqlite3_column_text(statement, 0));
        }
        ++other_sources;
    }
    (void)sqlite3_reset(statement);
    (void)sqlite3_clear_bindings(statement);
    if (result != SQLITE_DONE) {
        return fail(db, "cannot query fingerprint sources");
    }
    if (other_sources > 0U && other_sources < SN_SCAN_DB_MATCH_EVENT_MAX_SOURCES) {
        (void)snprintf(detail, sizeof(detail), "shared_with=%u example=%s",
                       other_sources, first_other);
        ++db->stats.fingerprint_matches;
        if (!insert_event(db, timestamp_us, "fingerprint_match", source, scan, detail)) {
            return false;
        }
    }

    statement = db->statements[ST_INSERT_SOURCE_FP];
    bind_source_fp(statement, source, scan);
    (void)sqlite3_bind_int64(statement, 4, timestamp_us);
    return step_done(db, ST_INSERT_SOURCE_FP, "cannot insert source fingerprint");
}

static bool correlate_hops(struct sn_scan_db *db, const char *source,
                           const struct sn_scan_observation *scan, long long timestamp_us)
{
    sqlite3_stmt *statement = db->statements[ST_RECENT_HOPS];
    bool any = false;
    bool near = false;
    int latest = -1;
    int result;

    (void)sqlite3_bind_text(statement, 1, source, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_text(statement, 2, scan->fingerprint_class, -1, SQLITE_TRANSIENT);
    while ((result = sqlite3_step(statement)) == SQLITE_ROW) {
        int hops = sqlite3_column_int(statement, 0);
        int difference = hops - (int)scan->hop_distance;

        if (!any) {
            latest = hops;
        }
        any = true;
        if (difference >= -1 && difference <= 1) {
            near = true;
        }
    }
    (void)sqlite3_reset(statement);
    (void)sqlite3_clear_bindings(statement);
    if (result != SQLITE_DONE) {
        return fail(db, "cannot query source hops");
    }
    if (any && !near) {
        char detail[48];

        (void)snprintf(detail, sizeof(detail), "hops=%u previous=%d",
                       (unsigned int)scan->hop_distance, latest);
        ++db->stats.hop_changes;
        if (!insert_event(db, timestamp_us, "hop_change", source, scan, detail)) {
            return false;
        }
    }
    statement = db->statements[ST_UPSERT_HOP];
    (void)sqlite3_bind_text(statement, 1, source, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_text(statement, 2, scan->fingerprint_class, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_int(statement, 3, scan->hop_distance);
    (void)sqlite3_bind_int64(statement, 4, timestamp_us);
    return step_done(db, ST_UPSERT_HOP, "cannot update source hops");
}

static bool record(struct sn_scan_db *db, const struct sn_scan_observation *scan,
                   const struct sn_packet_view *view, long long timestamp_us)
{
    char source[16];
    char destination[16];
    sqlite3_stmt *statement;

    format_ipv4(scan->source_ipv4, source, sizeof(source));
    format_ipv4(scan->destination_ipv4, destination, sizeof(destination));
    if (db->raw_capped) {
        ++db->stats.raw_capped;
    } else if (!insert_observation(db, scan, view, source, destination, timestamp_us)) {
        return false;
    }

    statement = db->statements[ST_UPSERT_DAILY];
    (void)sqlite3_bind_text(statement, 1, source, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_text(statement, 2, sn_scan_kind_name(scan->kind), -1, SQLITE_STATIC);
    (void)sqlite3_bind_text(statement, 3, scan->fingerprint_class, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_text(statement, 4, scan->fingerprint, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_int64(statement, 5, timestamp_us);
    if (!step_done(db, ST_UPSERT_DAILY, "cannot update daily scan aggregate")) {
        return false;
    }
    if (scan->protocol == 6U || scan->protocol == 17U) {
        statement = db->statements[ST_UPSERT_PORT];
        (void)sqlite3_bind_text(statement, 1, source, -1, SQLITE_TRANSIENT);
        (void)sqlite3_bind_int(statement, 2, scan->protocol);
        (void)sqlite3_bind_int(statement, 3, scan->destination_port);
        (void)sqlite3_bind_int64(statement, 4, timestamp_us);
        if (!step_done(db, ST_UPSERT_PORT, "cannot update daily port aggregate")) {
            return false;
        }
    }

    if (index_capped(db)) {
        ++db->stats.index_capped;
        return true;
    }
    statement = db->statements[ST_UPSERT_SOURCE];
    (void)sqlite3_bind_text(statement, 1, source, -1, SQLITE_TRANSIENT);
    (void)sqlite3_bind_int64(statement, 2, timestamp_us);
    (void)sqlite3_bind_text(statement, 3, db->day_text, -1, SQLITE_STATIC);
    return step_done(db, ST_UPSERT_SOURCE, "cannot update scan source") &&
           correlate_fingerprint(db, source, scan, timestamp_us) &&
           correlate_hops(db, source, scan, timestamp_us);
}

bool sn_scan_db_observe(struct sn_scan_db *db, const struct sn_capture_packet *packet)
{
    struct sn_packet_view view;
    struct sn_scan_observation scan;
    long long second;
    long long timestamp_us;
    long long day;

    if (db == NULL || db->stats.failed) {
        return false;
    }
    if (packet == NULL || packet->data == NULL || packet->timestamp.tv_sec < 0 ||
        (long long)packet->timestamp.tv_sec > MAX_TIMESTAMP_SECONDS ||
        packet->timestamp.tv_usec < 0 || packet->timestamp.tv_usec >= 1000000 ||
        sn_packet_parse_link_ipv4(packet->data, packet->captured_length, packet->link_type,
                                  &view) != SN_PACKET_OK ||
        !sn_scan_classify(&view, &scan)) {
        return true;
    }
    if (db->options.local_ipv4_known &&
        memcmp(scan.source_ipv4, db->options.local_ipv4, 4U) == 0) {
        ++db->stats.ignored_local;
        return true;
    }
    second = (long long)packet->timestamp.tv_sec;
    if (second != db->rate_second) {
        db->rate_second = second;
        db->rate_count = 0U;
    }
    if (db->rate_count >= db->options.max_per_second) {
        ++db->stats.rate_limited;
        return true;
    }
    ++db->rate_count;
    timestamp_us = second * MICROSECONDS_PER_SECOND + (long long)packet->timestamp.tv_usec;
    day = second / SECONDS_PER_DAY;
    if (day != db->current_day) {
        if (db->db != NULL && !commit(db)) {
            return false;
        }
        close_day(db);
        if (!open_day(db, day)) {
            return false;
        }
    }
    if (!begin(db, second)) {
        return false;
    }
    if (!record(db, &scan, &view, timestamp_us)) {
        return false;
    }
    ++db->stats.recorded;
    if (timestamp_us > db->last_timestamp_us) {
        db->last_timestamp_us = timestamp_us;
    }
    ++db->pending;
    if (db->pending >= COMMIT_BATCH || second - db->transaction_second >= 1LL) {
        return commit(db);
    }
    return true;
}

bool sn_scan_db_flush(struct sn_scan_db *db)
{
    if (db == NULL || db->stats.failed) {
        return false;
    }
    return commit(db);
}

const struct sn_scan_db_stats *sn_scan_db_stats(const struct sn_scan_db *db)
{
    return db != NULL ? &db->stats : NULL;
}

const char *sn_scan_db_error(const struct sn_scan_db *db)
{
    return db != NULL ? db->error : "no scan database";
}

bool sn_scan_db_close(struct sn_scan_db *db)
{
    bool ok;

    if (db == NULL) {
        return true;
    }
    ok = !db->stats.failed;
    if (ok && db->db != NULL) {
        struct timespec now;

        if (db->options.source == SN_SCAN_DB_LIVE &&
            clock_gettime(CLOCK_REALTIME, &now) == 0) {
            db->last_timestamp_us = (long long)now.tv_sec * MICROSECONDS_PER_SECOND +
                                    (long long)now.tv_nsec / 1000LL;
        }
        ok = begin(db, db->transaction_second) && commit(db);
    }
    close_day(db);
    if (db->directory_fd >= 0) {
        (void)close(db->directory_fd);
    }
    free(db);
    return ok;
}
