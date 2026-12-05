#!/usr/bin/env python3
"""Assemble sniffit-scancap daily SQLite files into one database and report correlations.

Inputs are opened read-only. Source addresses are unauthenticated packet claims.
"""

import argparse
import datetime
import os
import re
import sqlite3
import stat
import sys
import urllib.parse

DAY_FILE = re.compile(r"^scancap-(\d{4})(\d{2})(\d{2})\.sqlite3$")
INDEX_FILE = "scancap-index.sqlite3"
INDEX_TABLES = ("sources", "source_fingerprints", "source_hops", "events")
MATCH_MAX_SOURCES = 16


def default_directory():
    state = os.environ.get("XDG_STATE_HOME", "")
    if not state.startswith("/"):
        state = os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(state, "sniffit-ng", "scancap")


def read_only_uri(path):
    return "file:" + urllib.parse.quote(os.path.abspath(path)) + "?mode=ro"


def find_day_files(directory):
    days = []
    for name in sorted(os.listdir(directory)):
        match = DAY_FILE.match(name)
        if not match:
            continue
        try:
            day = datetime.date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
        except ValueError:
            continue
        path = os.path.join(directory, name)
        if stat.S_ISREG(os.lstat(path).st_mode):
            days.append((day, path))
    return days


def open_output(path, force):
    if path is None:
        return sqlite3.connect("file::memory:", uri=True)
    if os.path.lexists(path):
        if not force:
            raise SystemExit(f"{path} exists; use --force to replace it")
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise SystemExit(f"{path} is not a regular file")
        os.unlink(path)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(descriptor)
    uri = "file:" + urllib.parse.quote(os.path.abspath(path)) + "?mode=rw"
    return sqlite3.connect(uri, uri=True)


def copy_table(output, schema, table, day=None, first=False):
    day_column = f"'{day.isoformat()}' AS day, " if day is not None else ""
    if first:
        output.execute(f"CREATE TABLE IF NOT EXISTS main.{table} AS "
                       f"SELECT {day_column}* FROM {schema}.{table} WHERE 0")
    output.execute(f"INSERT INTO main.{table} SELECT {day_column}* FROM {schema}.{table}")


def assemble(output, directory, days, raw_days):
    day_files = find_day_files(directory)
    if not day_files:
        raise SystemExit(f"no scancap day files in {directory}")
    newest = day_files[-1][0]
    keep_from = newest - datetime.timedelta(days=days - 1)
    raw_from = newest - datetime.timedelta(days=raw_days - 1)
    created = set()
    used = []
    for day, path in day_files:
        if day < keep_from:
            continue
        output.execute("ATTACH DATABASE ? AS d", (read_only_uri(path),))
        tables = ["sessions", "source_daily", "source_ports_daily"]
        if day >= raw_from:
            tables.append("observations")
        for table in tables:
            copy_table(output, "d", table, day, table not in created)
            created.add(table)
        output.commit()
        output.execute("DETACH DATABASE d")
        used.append(day)
    index_path = os.path.join(directory, INDEX_FILE)
    if os.path.isfile(index_path):
        output.execute("ATTACH DATABASE ? AS i", (read_only_uri(index_path),))
        for table in INDEX_TABLES:
            copy_table(output, "i", table, first=True)
        output.commit()
        output.execute("DETACH DATABASE i")
    output.execute("CREATE TABLE IF NOT EXISTS main.assembly(key TEXT PRIMARY KEY, value TEXT)")
    output.executemany("INSERT OR REPLACE INTO main.assembly VALUES (?, ?)", [
        ("newest_day", newest.isoformat()),
        ("oldest_day", used[0].isoformat()),
        ("raw_from_day", raw_from.isoformat()),
        ("day_files", str(len(used))),
    ])
    output.commit()
    return used


def utc(microseconds):
    return datetime.datetime.fromtimestamp(microseconds / 1e6, datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def table_exists(output, table):
    return output.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                          (table,)).fetchone() is not None


def report(output, used, limit, out=sys.stdout):
    print(f"sniffit-scancap report: {len(used)} day files {used[0]} .. {used[-1]}", file=out)
    print("IPv4 sources are unauthenticated claims; fingerprints are heuristics.", file=out)
    if table_exists(output, "source_daily"):
        print("\nKinds (30-day aggregate):", file=out)
        for kind, packets, sources in output.execute(
                "SELECT kind, sum(packets), count(DISTINCT src) FROM source_daily "
                "GROUP BY kind ORDER BY 2 DESC"):
            print(f"  {kind:<14} packets={packets} sources={sources}", file=out)
    if table_exists(output, "sources"):
        print(f"\nPersistent sources (top {limit} by days seen):", file=out)
        query = ("SELECT s.src, s.days_seen, s.packets, s.first_us, s.last_us, "
                 "(SELECT count(*) FROM source_fingerprints f WHERE f.src = s.src), "
                 "(SELECT count(*) FROM source_hops h WHERE h.src = s.src) "
                 "FROM sources s ORDER BY s.days_seen DESC, s.packets DESC LIMIT ?")
        for src, days_seen, packets, first, last, fingerprints, hops in output.execute(
                query, (limit,)):
            print(f"  {src:<15} days={days_seen} packets={packets} fingerprints={fingerprints} "
                  f"hop_values={hops} first={utc(first)} last={utc(last)}", file=out)
    if table_exists(output, "events"):
        print(f"\nEvents (latest {limit}):", file=out)
        for ts, event, src, fp_class, fingerprint, detail in output.execute(
                "SELECT ts_us, event, src, fp_class, fingerprint, detail FROM events "
                "ORDER BY ts_us DESC LIMIT ?", (limit,)):
            print(f"  {utc(ts)} {event} {src} {fp_class} {fingerprint} {detail}", file=out)
    if table_exists(output, "source_fingerprints"):
        print(f"\nShared fingerprints (2-{MATCH_MAX_SOURCES - 1} claimed sources):", file=out)
        for fp_class, fingerprint, count, sources in output.execute(
                "SELECT fp_class, fingerprint, count(*), group_concat(src, ' ') FROM "
                "source_fingerprints GROUP BY fp_class, fingerprint HAVING count(*) BETWEEN 2 "
                "AND ? ORDER BY count(*) DESC LIMIT ?", (MATCH_MAX_SOURCES - 1, limit)):
            print(f"  {fingerprint} sources={count}: {sources}", file=out)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", default=default_directory(),
                        help="scancap directory (default: %(default)s)")
    parser.add_argument("--output", help="assembled SQLite file (owner-only); omit for report only")
    parser.add_argument("--force", action="store_true", help="replace an existing --output file")
    parser.add_argument("--days", type=int, default=30, help="aggregate window in days")
    parser.add_argument("--raw-days", type=int, default=7, help="raw observation window in days")
    parser.add_argument("--report", action="store_true", help="print a correlation report")
    parser.add_argument("--limit", type=int, default=20, help="rows per report section")
    args = parser.parse_args(argv)
    if args.days < 1 or args.raw_days < 1 or args.raw_days > args.days or args.limit < 1:
        parser.error("require 1 <= --raw-days <= --days and --limit >= 1")
    if not os.path.isdir(args.dir):
        parser.error(f"{args.dir} is not a directory")
    output = open_output(args.output, args.force)
    try:
        used = assemble(output, args.dir, args.days, args.raw_days)
        if args.report or args.output is None:
            report(output, used, args.limit)
        if args.output is not None:
            print(f"assembled {len(used)} day files into {args.output}", file=sys.stderr)
    finally:
        output.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
