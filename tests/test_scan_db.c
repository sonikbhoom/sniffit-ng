#include "sniffit_ng/scan_db.h"
#include "test_scan_frames.h"
#include "test_temp.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DAY 86400L

static const uint8_t local_ipv4[4] = {192U, 0U, 2U, 10U};
static long base_day_seconds;

struct packet_buffer {
    uint8_t frame[SCAN_FRAME_CAPACITY];
    struct sn_capture_packet packet;
};

static void make_syn(struct packet_buffer *buffer, const uint8_t source[4], uint8_t ttl,
                     uint16_t window, uint16_t port, uint8_t flags, long seconds)
{
    struct scan_ip_spec spec = {.ttl = ttl, .ip_id = 7U, .dont_fragment = true};
    uint8_t tcp[64];
    size_t tcp_length = scan_build_tcp(tcp, 40000U, port, flags, window, scan_mss_only_options,
                                       sizeof(scan_mss_only_options), 0U);

    memcpy(spec.source, source, 4U);
    memcpy(spec.destination, local_ipv4, 4U);
    buffer->packet.data = buffer->frame;
    buffer->packet.captured_length = scan_build_frame(buffer->frame, &spec, 6U, tcp, tcp_length);
    buffer->packet.wire_length = buffer->packet.captured_length;
    buffer->packet.link_type = SN_PACKET_LINK_ETHERNET;
    buffer->packet.timestamp.tv_sec = seconds;
    buffer->packet.timestamp.tv_usec = 5;
}

static void observe_syn(struct sn_scan_db *db, const uint8_t source[4], uint8_t ttl,
                        uint16_t window, uint16_t port, long seconds)
{
    struct packet_buffer buffer;

    make_syn(&buffer, source, ttl, window, port, 0x02U, seconds);
    assert(sn_scan_db_observe(db, &buffer.packet));
}

static void day_path(char *path, size_t capacity, const char *directory, long day_offset)
{
    time_t seconds = (time_t)(base_day_seconds + day_offset * DAY);
    struct tm date;

    assert(gmtime_r(&seconds, &date) != NULL);
    assert(snprintf(path, capacity, "%s/scancap-%04d%02d%02d.sqlite3", directory,
                    date.tm_year + 1900, date.tm_mon + 1, date.tm_mday) > 0);
}

static long long query_int(const char *path, const char *sql)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *statement = NULL;
    long long value;

    assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    if (sqlite3_prepare_v2(db, sql, -1, &statement, NULL) != SQLITE_OK) {
        fprintf(stderr, "query failed: %s: %s\n", sql, sqlite3_errmsg(db));
        abort();
    }
    assert(sqlite3_step(statement) == SQLITE_ROW);
    value = sqlite3_column_int64(statement, 0);
    sqlite3_finalize(statement);
    sqlite3_close(db);
    return value;
}

static struct sn_scan_db *open_db(const char *directory, bool head, unsigned int per_second)
{
    struct sn_scan_db_options options;
    char error[256] = {0};
    struct sn_scan_db *db;

    sn_scan_db_options_init(&options);
    options.directory = directory;
    options.interface_name = "test0";
    options.version = "test";
    options.source = SN_SCAN_DB_REPLAY;
    options.store_packet_head = head;
    options.local_ipv4_known = true;
    memcpy(options.local_ipv4, local_ipv4, 4U);
    if (per_second != 0U) {
        options.max_per_second = per_second;
    }
    db = sn_scan_db_open(&options, error, sizeof(error));
    if (db == NULL) {
        fprintf(stderr, "open failed: %s\n", error);
    }
    assert(db != NULL);
    return db;
}

static void remove_scancap_directory(const char *directory)
{
    DIR *listing = opendir(directory);
    struct dirent *entry;
    char path[1024];

    if (listing == NULL) {
        assert(errno == ENOENT);
        return;
    }
    while ((entry = readdir(listing)) != NULL) {
        if (strncmp(entry->d_name, "scancap-", 8U) == 0) {
            assert(snprintf(path, sizeof(path), "%s/%s", directory, entry->d_name) > 0);
            assert(unlink(path) == 0);
        }
    }
    closedir(listing);
    assert(rmdir(directory) == 0);
}

/* Day 0: change, match, hop change, local ignore; day 1: second day for one source. */
static void record_correlation_scenario(const char *directory)
{
    static const uint8_t scanner[4] = {198U, 51U, 100U, 7U};
    static const uint8_t twin[4] = {203U, 0U, 113U, 5U};
    struct packet_buffer buffer;
    struct sn_scan_db *db = open_db(directory, true, 0U);
    const struct sn_scan_db_stats *stats;
    char path[1024];
    struct stat info;

    observe_syn(db, scanner, 52U, 1024U, 22U, base_day_seconds + 10L);
    observe_syn(db, scanner, 52U, 1024U, 23U, base_day_seconds + 11L);
    observe_syn(db, scanner, 52U, 65535U, 80U, base_day_seconds + 12L);
    observe_syn(db, twin, 50U, 1024U, 22U, base_day_seconds + 13L);
    observe_syn(db, scanner, 40U, 1024U, 25U, base_day_seconds + 14L);
    observe_syn(db, local_ipv4, 64U, 1024U, 22U, base_day_seconds + 15L);
    make_syn(&buffer, scanner, 52U, 1024U, 22U, 0x12U, base_day_seconds + 16L);
    assert(sn_scan_db_observe(db, &buffer.packet));
    buffer.packet.captured_length = 20U;
    assert(sn_scan_db_observe(db, &buffer.packet));
    assert(sn_scan_db_flush(db));

    stats = sn_scan_db_stats(db);
    assert(stats->recorded == 5U && stats->ignored_local == 1U);
    assert(stats->fingerprint_changes == 1U && stats->fingerprint_matches == 1U);
    assert(stats->hop_changes == 1U && !stats->failed);

    day_path(path, sizeof(path), directory, 0L);
    assert(query_int(path, "SELECT count(*) FROM observations") == 5);
    assert(query_int(path, "SELECT length(head) FROM observations LIMIT 1") == 44);
    assert(query_int(path, "SELECT count(*) FROM source_ports_daily WHERE src = '198.51.100.7'") == 4);
    assert(query_int(path, "SELECT packets FROM source_daily WHERE src = '198.51.100.7' AND "
                           "fingerprint = 'tcp:t64:df1:w1024:o=M1460'") == 3);
    assert(stat(path, &info) == 0 && (info.st_mode & 0777U) == 0600U);
    assert(stat(directory, &info) == 0 && (info.st_mode & 0777U) == 0700U);

    observe_syn(db, scanner, 52U, 1024U, 22U, base_day_seconds + DAY + 5L);
    assert(sn_scan_db_close(db));

    assert(snprintf(path, sizeof(path), "%s/scancap-index.sqlite3", directory) > 0);
    assert(stat(path, &info) == 0 && (info.st_mode & 0777U) == 0600U);
    assert(query_int(path, "SELECT days_seen FROM sources WHERE src = '198.51.100.7'") == 2);
    assert(query_int(path, "SELECT days_seen FROM sources WHERE src = '203.0.113.5'") == 1);
    assert(query_int(path, "SELECT count(*) FROM events WHERE event = 'fingerprint_change' "
                           "AND src = '198.51.100.7' AND detail = "
                           "'previous=tcp:t64:df1:w1024:o=M1460'") == 1);
    assert(query_int(path, "SELECT count(*) FROM events WHERE event = 'fingerprint_match' "
                           "AND src = '203.0.113.5'") == 1);
    assert(query_int(path, "SELECT count(*) FROM events WHERE event = 'hop_change' "
                           "AND detail = 'hops=24 previous=12'") == 1);
    assert(query_int(path, "SELECT count(*) FROM sources WHERE src = '192.0.2.10'") == 0);
}

static void test_retention(const char *directory)
{
    static const uint8_t scanner[4] = {198U, 51U, 100U, 7U};
    struct sn_scan_db *db = open_db(directory, true, 0U);
    char path[1024];
    char index_path[1024];

    observe_syn(db, scanner, 52U, 1024U, 22U, base_day_seconds + 9L * DAY);
    assert(sn_scan_db_flush(db));
    day_path(path, sizeof(path), directory, 0L);
    assert(query_int(path, "SELECT count(*) FROM observations") == 0);
    assert(query_int(path, "SELECT value FROM meta WHERE key = 'raw_pruned'") == 1);
    assert(query_int(path, "SELECT count(*) FROM source_daily") == 3);

    day_path(path, sizeof(path), directory, 1L);
    assert(snprintf(index_path, sizeof(index_path), "%s-wal", path) > 0);
    FILE *sidecar = fopen(index_path, "wb");
    assert(sidecar != NULL);
    assert(fclose(sidecar) == 0);
    assert(snprintf(index_path, sizeof(index_path), "%s-shm", path) > 0);
    sidecar = fopen(index_path, "wb");
    assert(sidecar != NULL);
    assert(fclose(sidecar) == 0);

    observe_syn(db, scanner, 52U, 1024U, 22U, base_day_seconds + 31L * DAY);
    assert(sn_scan_db_close(db));
    assert(snprintf(index_path, sizeof(index_path), "%s-wal", path) > 0);
    assert(access(index_path, F_OK) != 0);
    assert(snprintf(index_path, sizeof(index_path), "%s-shm", path) > 0);
    assert(access(index_path, F_OK) != 0);
    assert(access(path, F_OK) != 0);
    day_path(path, sizeof(path), directory, 1L);
    assert(access(path, F_OK) != 0);
    day_path(path, sizeof(path), directory, 9L);
    assert(access(path, F_OK) == 0);
    assert(snprintf(index_path, sizeof(index_path), "%s/scancap-index.sqlite3", directory) > 0);
    assert(query_int(index_path, "SELECT count(*) FROM sources WHERE src = '203.0.113.5'") == 0);
    assert(query_int(index_path, "SELECT count(*) FROM sources WHERE src = '198.51.100.7'") == 1);
    assert(query_int(index_path, "SELECT count(*) FROM events") == 0);

    db = open_db(directory, true, 0U);
    observe_syn(db, scanner, 52U, 1024U, 22U, base_day_seconds + 31L * DAY + 60L);
    assert(sn_scan_db_close(db));
    day_path(path, sizeof(path), directory, 31L);
    assert(query_int(path, "SELECT count(*) FROM sessions") == 2);
    assert(query_int(path, "SELECT count(*) FROM sessions WHERE ended_us IS NULL") == 0);
}

static void test_limits_and_head_policy(const char *root)
{
    static const uint8_t scanner[4] = {198U, 51U, 100U, 9U};
    struct sn_scan_db_options options;
    char directory[1024];
    char path[1024];
    char error[256];
    struct sn_scan_db *db;

    assert(snprintf(directory, sizeof(directory), "%s/nohead", root) > 0);
    db = open_db(directory, false, 2U);
    observe_syn(db, scanner, 52U, 1024U, 1U, base_day_seconds + 100L);
    observe_syn(db, scanner, 52U, 1024U, 2U, base_day_seconds + 100L);
    observe_syn(db, scanner, 52U, 1024U, 3U, base_day_seconds + 100L);
    assert(sn_scan_db_stats(db)->rate_limited == 1U);
    {
        struct packet_buffer buffer;

        make_syn(&buffer, scanner, 52U, 1024U, 4U, 0x02U, 0L);
        buffer.packet.timestamp.tv_sec = (time_t)253402300800LL;
        assert(sn_scan_db_observe(db, &buffer.packet));
        assert(sn_scan_db_stats(db)->recorded == 2U);
    }
    assert(sn_scan_db_close(db));
    day_path(path, sizeof(path), directory, 0L);
    assert(query_int(path, "SELECT count(*) FROM observations WHERE head IS NULL") == 2);
    assert(query_int(path, "SELECT rate_limited FROM sessions") == 1);
    remove_scancap_directory(directory);

    assert(snprintf(directory, sizeof(directory), "%s/capped", root) > 0);
    sn_scan_db_options_init(&options);
    options.directory = directory;
    options.source = SN_SCAN_DB_REPLAY;
    options.max_day_bytes = 1UL;
    db = sn_scan_db_open(&options, error, sizeof(error));
    assert(db != NULL);
    observe_syn(db, scanner, 52U, 1024U, 1U, base_day_seconds + 100L);
    assert(sn_scan_db_stats(db)->raw_capped == 1U);
    assert(sn_scan_db_close(db));
    day_path(path, sizeof(path), directory, 0L);
    assert(query_int(path, "SELECT count(*) FROM observations") == 0);
    assert(query_int(path, "SELECT count(*) FROM source_daily") == 1);
    remove_scancap_directory(directory);

    assert(snprintf(directory, sizeof(directory), "%s/shared", root) > 0);
    {
        mode_t previous_umask = umask(0U);

        assert(mkdir(directory, 0755) == 0);
        (void)umask(previous_umask);
    }
    options.directory = directory;
    assert(sn_scan_db_open(&options, error, sizeof(error)) == NULL);
    assert(strstr(error, "no group/other access") != NULL);
    assert(rmdir(directory) == 0);

    options.directory = "relative/scancap";
    assert(sn_scan_db_open(&options, error, sizeof(error)) == NULL);
    options.directory = root;
    options.raw_days = 31U;
    assert(sn_scan_db_open(&options, error, sizeof(error)) == NULL);
}

static void test_resolve_directory(void)
{
    char directory[SN_SCAN_DB_PATH_CAPACITY];
    char error[256];
    char *saved_home = getenv("HOME") != NULL ? strdup(getenv("HOME")) : NULL;

    assert(sn_scan_db_resolve_directory("/var/log/sniffit/priority.jsonl", directory,
                                        sizeof(directory), error, sizeof(error)));
    assert(strcmp(directory, "/var/log/sniffit/scancap") == 0);
    assert(sn_scan_db_resolve_directory("/priority.jsonl", directory, sizeof(directory),
                                        error, sizeof(error)));
    assert(strcmp(directory, "/scancap") == 0);
    assert(setenv("XDG_STATE_HOME", "/state", 1) == 0);
    assert(sn_scan_db_resolve_directory("", directory, sizeof(directory), error, sizeof(error)));
    assert(strcmp(directory, "/state/sniffit-ng/scancap") == 0);
    assert(unsetenv("XDG_STATE_HOME") == 0 && setenv("HOME", "/home/tester", 1) == 0);
    assert(sn_scan_db_resolve_directory(NULL, directory, sizeof(directory), error, sizeof(error)));
    assert(strcmp(directory, "/home/tester/.local/state/sniffit-ng/scancap") == 0);
    assert(unsetenv("HOME") == 0);
    assert(!sn_scan_db_resolve_directory("", directory, sizeof(directory), error, sizeof(error)));
    assert(!sn_scan_db_resolve_directory("/x", directory, 4U, error, sizeof(error)));
    if (saved_home != NULL) {
        assert(setenv("HOME", saved_home, 1) == 0);
        free(saved_home);
    }
}

int main(int argc, char **argv)
{
    struct tm date = {.tm_year = 2026 - 1900, .tm_mon = 10, .tm_mday = 1};
    char root[4096];
    char directory[4200];

    base_day_seconds = (long)timegm(&date);
    assert(sn_test_temp_template(root, sizeof(root), "sniffit-ng-scan-db"));
    assert(mkdtemp(root) != NULL);
    assert(snprintf(directory, sizeof(directory), "%s/nested/scancap", root) > 0);

    record_correlation_scenario(directory);
    test_retention(directory);
    remove_scancap_directory(directory);
    assert(snprintf(directory, sizeof(directory), "%s/nested", root) > 0);
    assert(rmdir(directory) == 0);
    test_limits_and_head_policy(root);
    test_resolve_directory();
    assert(rmdir(root) == 0);

    if (argc == 2 && argv[1][0] == '/') {
        assert(mkdir(argv[1], 0700) == 0 || errno == EEXIST);
        assert(snprintf(directory, sizeof(directory), "%s/scancap", argv[1]) > 0);
        remove_scancap_directory(directory);
        record_correlation_scenario(directory);
    }
    puts("scan database tests passed");
    return 0;
}
