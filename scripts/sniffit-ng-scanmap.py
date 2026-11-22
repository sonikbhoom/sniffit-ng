#!/usr/bin/env python3
"""Summarize a Sniffit NG priority-port log and build a GeoJSON map of sources.

Reads the JSON Lines file written when ``priority_log`` is configured. Without
``--lookup`` it works entirely offline. With ``--lookup`` it sends the observed
source addresses to third-party services (RDAP via rdap.org and the RIR
servers it redirects to, and ipwho.is from ipwhois.io), so it asks for
confirmation first. Only globally routable IPv4 addresses are ever looked up.

Source addresses of SYN-only packets can be spoofed; treat results as
unauthenticated claims, not proof of who is scanning you.
"""

import argparse
import ipaddress
import json
import math
import os
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime

CACHE_VERSION = 1
MAX_RESPONSE_BYTES = 1 << 20
RDAP_URL = "https://rdap.org/ip/{ip}"
IPWHOIS_URL = "https://ipwho.is/{ip}"
USER_AGENT = "sniffit-ng-scanmap/1.0"
NOTICE = ("Source addresses are unauthenticated claims; SYN-only traffic can "
          "be spoofed. Geolocation is approximate.")


def expand_logs(paths, include_rotated=True):
    """Return the given logs plus rotated siblings (PATH.1, PATH.2, ...), oldest first.

    Duplicates are dropped, so passing both PATH and PATH.1 never double counts.
    """
    ordered = []
    seen = set()

    def add(path):
        real = os.path.realpath(path)
        if real not in seen:
            seen.add(real)
            ordered.append(path)

    for path in paths:
        if include_rotated:
            rotated = []
            index = 1
            while os.path.isfile("%s.%d" % (path, index)):
                rotated.append("%s.%d" % (path, index))
                index += 1
            for name in reversed(rotated):
                add(name)
        add(path)
    return ordered


def parse_log(paths):
    """Aggregate log lines per source address. Returns (sources, stats)."""
    sources = {}
    stats = {"lines": 0, "records": 0, "malformed": 0,
             "metadata_records": 0, "sessions": {}}
    for path in paths:
        with open(path, "r", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                line = line.strip()
                if not line:
                    continue
                stats["lines"] += 1
                session_record = _parse_session_record(line)
                if session_record is not None:
                    session = stats["sessions"].setdefault(session_record["session"], {})
                    if session_record["type"] == "session_start":
                        session.update({"started_unix": session_record["started_unix"],
                                        "source": session_record["source"],
                                        "start_observed": True})
                    else:
                        session.update({"ended_unix": session_record["ended_unix"],
                                        "elapsed_ms": session_record["elapsed_ms"],
                                        "end_observed": True})
                        if "started_unix" in session_record:
                            session.setdefault("started_unix", session_record["started_unix"])
                            session.setdefault("source", session_record["source"])
                    stats["metadata_records"] += 1
                    continue
                record = _parse_record(line)
                if record is None:
                    stats["malformed"] += 1
                    continue
                stats["records"] += 1
                entry = sources.setdefault(record["src"], {
                    "packets": 0, "syn_packets": 0, "ports": {},
                    "first_seen": record["ts"], "last_seen": record["ts"], "days": {},
                    "sessions": {}, "unknown_session_packets": 0,
                })
                entry["packets"] += 1
                if "S" in record["flags"] and "A" not in record["flags"]:
                    entry["syn_packets"] += 1
                key = "%d/%s" % (record["dport"], record["proto"])
                entry["ports"][key] = entry["ports"].get(key, 0) + 1
                entry["first_seen"] = min(entry["first_seen"], record["ts"])
                entry["last_seen"] = max(entry["last_seen"], record["ts"])
                day = entry["days"].setdefault(record["ts"][:10],
                                              {"packets": 0, "ports": {}, "sessions": {},
                                               "unknown_session_packets": 0})
                day["packets"] += 1
                day["ports"][key] = day["ports"].get(key, 0) + 1
                session_id = record.get("session")
                if session_id is None:
                    entry["unknown_session_packets"] += 1
                    day["unknown_session_packets"] += 1
                else:
                    entry["sessions"][session_id] = entry["sessions"].get(session_id, 0) + 1
                    day["sessions"][session_id] = day["sessions"].get(session_id, 0) + 1
                    session = stats["sessions"].setdefault(session_id, {})
                    if "session_started_unix" in record:
                        session.setdefault("started_unix", record["session_started_unix"])
                        session.setdefault("source", record["session_source"])
    return sources, stats


def _session_id_valid(value):
    return (isinstance(value, str) and len(value) == 32 and
            all(character in "0123456789abcdef" for character in value))


def _parse_session_record(line):
    try:
        data = json.loads(line)
        kind = data["type"]
        session_id = data["session"]
        if not _session_id_valid(session_id):
            return None
        if kind == "session_start":
            started = data["started_unix"]
            source = data["source"]
            if type(started) is not int or started < 0 or source not in ("live", "replay"):
                return None
        elif kind == "session_end":
            ended = data["ended_unix"]
            elapsed = data["elapsed_ms"]
            if type(ended) is not int or ended < 0 or type(elapsed) is not int or elapsed < 0:
                return None
            if ("started_unix" in data and
                    (type(data["started_unix"]) is not int or data["started_unix"] < 0 or
                     data.get("source") not in ("live", "replay"))):
                return None
        else:
            return None
        return data
    except (ValueError, KeyError, TypeError):
        return None


def _parse_record(line):
    try:
        data = json.loads(line)
        ts = data["ts"]
        datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ")
        src = str(ipaddress.IPv4Address(data["src"]))
        proto = data["proto"]
        dport = int(data["dport"])
        flags = data.get("flags", "")
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return None
    if proto not in ("tcp", "udp") or not 0 < dport < 65536 or not isinstance(flags, str):
        return None
    record = {"ts": ts, "src": src, "proto": proto, "dport": dport, "flags": flags}
    if "session" in data:
        session_id = data["session"]
        started = data.get("session_started_unix")
        source = data.get("session_source")
        if (not _session_id_valid(session_id) or type(started) is not int or started < 0 or
                source not in ("live", "replay")):
            return None
        record.update({"session": session_id, "session_started_unix": started,
                       "session_source": source})
    return record


def classify(entry, sustained_packets):
    return "high-count" if entry["packets"] >= sustained_packets else "low-count"


def is_lookup_candidate(address):
    return ipaddress.IPv4Address(address).is_global


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError("refusing non-HTTPS redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def http_get_json(url, timeout):
    opener = urllib.request.build_opener(_HttpsOnlyRedirects)
    request = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "application/rdap+json, application/json",
    })
    with opener.open(request, timeout=timeout) as response:
        body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise ValueError("response too large")
    return json.loads(body.decode("utf-8"))


def _vcard_value(entity, field):
    vcard = entity.get("vcardArray")
    if not (isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list)):
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == field:
            return item[3] if isinstance(item[3], str) else None
    return None


def _walk_entities(entities):
    for entity in entities or []:
        if isinstance(entity, dict):
            yield entity
            yield from _walk_entities(entity.get("entities"))


def summarize_rdap(data):
    """Reduce an RDAP IP network response to the fields worth keeping."""
    cidrs = []
    for block in data.get("cidr0_cidrs", []) or []:
        if isinstance(block, dict) and "v4prefix" in block and "length" in block:
            cidrs.append("%s/%s" % (block["v4prefix"], block["length"]))
    result = {
        "name": data.get("name"),
        "handle": data.get("handle"),
        "country": data.get("country"),
        "range": "%s - %s" % (data.get("startAddress"), data.get("endAddress"))
        if data.get("startAddress") else None,
        "cidr": cidrs,
        "org": None,
        "abuse_email": None,
    }
    for entity in _walk_entities(data.get("entities")):
        roles = entity.get("roles") or []
        if result["org"] is None and "registrant" in roles:
            result["org"] = _vcard_value(entity, "fn") or _vcard_value(entity, "org")
        if result["abuse_email"] is None and "abuse" in roles:
            result["abuse_email"] = _vcard_value(entity, "email")
    return result


def summarize_ipwhois(data):
    if not isinstance(data, dict) or not data.get("success"):
        raise ValueError(str(data.get("message", "lookup failed")) if isinstance(data, dict)
                         else "unexpected response")
    connection = data.get("connection") or {}
    return {
        "latitude": data.get("latitude"),
        "longitude": data.get("longitude"),
        "country": data.get("country"),
        "country_code": data.get("country_code"),
        "region": data.get("region"),
        "city": data.get("city"),
        "asn": connection.get("asn"),
        "org": connection.get("org"),
        "isp": connection.get("isp"),
    }


class Cache:
    def __init__(self, path, ttl_seconds):
        self.path = path
        self.ttl = ttl_seconds
        self.entries = {}
        self.dirty = False
        if path and os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as stream:
                    data = json.load(stream)
                if data.get("version") == CACHE_VERSION and isinstance(data.get("entries"), dict):
                    self.entries = data["entries"]
            except (OSError, ValueError):
                self.entries = {}

    def get(self, provider, address, now):
        item = self.entries.get(address, {}).get(provider)
        if item and now - item.get("fetched", 0) < self.ttl:
            return item["data"]
        return None

    def put(self, provider, address, data, now):
        self.entries.setdefault(address, {})[provider] = {"fetched": now, "data": data}
        self.dirty = True

    def save(self):
        if not self.path or not self.dirty:
            return
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, mode=0o700, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(dir=directory, prefix=".scanmap-cache-")
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump({"version": CACHE_VERSION, "entries": self.entries}, stream)
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.path)
        except BaseException:
            if os.path.exists(temporary):
                os.unlink(temporary)
            raise


class Enricher:
    """Bounded, rate-limited, cached lookups. Never contacts non-global addresses."""

    PROVIDERS = {
        "rdap": (RDAP_URL, summarize_rdap),
        "ipwhois": (IPWHOIS_URL, summarize_ipwhois),
    }

    def __init__(self, providers, cache, fetch, max_lookups, min_interval, timeout,
                 clock=time.time, sleep=time.sleep, log=lambda message: None):
        self.providers = providers
        self.cache = cache
        self.fetch = fetch
        self.remaining = max_lookups
        self.min_interval = min_interval
        self.timeout = timeout
        self.clock = clock
        self.sleep = sleep
        self.log = log
        self.last_request = None
        self.failures = {name: 0 for name in providers}
        self.network_requests = 0

    def enrich(self, address):
        result = {}
        if not is_lookup_candidate(address):
            return result
        for name in self.providers:
            cached = self.cache.get(name, address, self.clock())
            if cached is not None:
                result[name] = cached
                continue
            if self.remaining <= 0 or self.failures[name] >= 3:
                continue
            url, summarize = self.PROVIDERS[name]
            if self.last_request is not None:
                wait = self.min_interval - (self.clock() - self.last_request)
                if wait > 0:
                    self.sleep(wait)
            self.remaining -= 1
            self.last_request = self.clock()
            self.network_requests += 1
            try:
                summary = summarize(self.fetch(url.format(ip=address), self.timeout))
            except (OSError, ValueError, urllib.error.URLError) as error:
                self.failures[name] += 1
                self.log("%s lookup failed for %s: %s" % (name, address, error))
                if self.failures[name] >= 3:
                    self.log("disabling %s for this run after repeated failures" % name)
                continue
            self.failures[name] = 0
            self.cache.put(name, address, summary, self.clock())
            result[name] = summary
        return result


def build_geojson(sources, enrichment, sustained_packets, stats):
    features = []
    unlocated = []
    for address in sorted(sources, key=lambda key: (-sources[key]["packets"], key)):
        entry = sources[address]
        properties = {
            "ip": address,
            "classification": classify(entry, sustained_packets),
            "packets": entry["packets"],
            "syn_packets": entry["syn_packets"],
            "ports": dict(sorted(entry["ports"].items())),
            "first_seen": entry["first_seen"],
            "last_seen": entry["last_seen"],
            "days": entry["days"],
            "sessions": entry["sessions"],
            "unknown_session_packets": entry["unknown_session_packets"],
        }
        details = enrichment.get(address, {})
        geo = details.get("ipwhois")
        if geo:
            for key in ("country", "region", "city", "asn", "org", "isp"):
                properties[key] = geo.get(key)
        if "rdap" in details:
            properties["rdap"] = details["rdap"]
        if (geo and type(geo.get("latitude")) in (int, float)
            and type(geo.get("longitude")) in (int, float)
            and math.isfinite(geo["latitude"]) and -90 <= geo["latitude"] <= 90
            and math.isfinite(geo["longitude"]) and -180 <= geo["longitude"] <= 180):
            features.append({
                "type": "Feature",
                "geometry": {"type": "Point",
                             "coordinates": [geo["longitude"], geo["latitude"]]},
                "properties": properties,
            })
        else:
            unlocated.append(properties)
    return {
        "type": "FeatureCollection",
        "features": features,
        "unlocated": unlocated,
        "summary": {
            "sources": len(sources),
            "located": len(features),
            "records": stats["records"],
            "malformed_lines": stats["malformed"],
            "metadata_records": stats["metadata_records"],
            "notice": NOTICE,
        },
        "sessions": stats["sessions"],
    }


def write_text_atomic(path, text):
    if path == "-":
        sys.stdout.write(text)
        return
    directory = os.path.dirname(os.path.abspath(path))
    descriptor, temporary = tempfile.mkstemp(dir=directory, prefix=".scanmap-out-")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def build_daily_mermaid(sources, day):
    lines = ["flowchart LR", '    title["Observations for %s UTC"]' % day]
    for address in sorted(sources, key=lambda value: int(ipaddress.IPv4Address(value))):
        entry = sources[address]
        if day not in entry["days"]:
            continue
        source_id = "ip_" + address.replace(".", "_")
        lines.append('    %s["%s (claimed source IP)"]' % (source_id, address))
        for observed_day, details in sorted(entry["days"].items()):
            day_id = source_id + "_day_" + observed_day.replace("-", "")
            lines.append('    %s --> %s["%s UTC: %d packets"]' %
                         (source_id, day_id, observed_day, details["packets"]))
            for session_id, count in sorted(details["sessions"].items()):
                lines.append('    %s --> session_%s["session %s"]' %
                             (day_id, session_id, session_id))
                lines[-1] = lines[-1].replace(" --> ", " -- %d packets --> " % count, 1)
            if details["unknown_session_packets"]:
                unknown_id = day_id + "_unknown"
                lines.append('    %s --> %s["unknown session: %d packets"]' %
                             (day_id, unknown_id, details["unknown_session_packets"]))
    return "\n".join(lines) + "\n"


def write_daily_mermaid(directory, sources):
    days = sorted({day for entry in sources.values() for day in entry["days"]})
    for day in days:
        path = os.path.join(directory, "scanmap-%s.mmd" % day)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(build_daily_mermaid(sources, day))
    return days


def report_asset(name):
    directory = os.path.dirname(os.path.abspath(__file__))
    for path in (os.path.join(directory, name),
                 os.path.join(directory, "..", "share", "sniffit-ng", name)):
        if os.path.isfile(path):
            return path
    raise OSError("offline report asset not found: " + name)


def build_html_report(collection):
    with open(report_asset("scanmap-report.html"), encoding="utf-8") as stream:
        template = stream.read()
    with open(report_asset("scanmap-world.geojson"), encoding="utf-8") as stream:
        world = json.load(stream)
    encoded = lambda value: json.dumps(value, ensure_ascii=True).replace("<", "\\u003c")
    return template.replace("__SCANMAP_WORLD__", encoded(world)).replace(
        "__SCANMAP_DATA__", encoded(collection))


def print_summary(collection, out):
    summary = collection["summary"]
    print("%d source(s), %d record(s), %d malformed line(s), %d located"
          % (summary["sources"], summary["records"], summary["malformed_lines"],
             summary["located"]), file=out)
    rows = [f["properties"] for f in collection["features"]] + collection["unlocated"]
    rows.sort(key=lambda row: (-row["packets"], row["ip"]))
    for row in rows[:20]:
        print("  %-15s %-10s %6d pkts  %s  %s" % (
            row["ip"], row["classification"], row["packets"],
            ",".join(row["ports"]), row.get("org") or row.get("isp") or ""), file=out)
    print(NOTICE, file=out)


def confirm_lookup(providers, count, assume_yes, stdin, stderr):
    names = {"rdap": "rdap.org (and the regional registry it redirects to)",
             "ipwhois": "ipwho.is (ipwhois.io)"}
    print("Lookup will send up to %d observed source address(es) to: %s."
          % (count, ", ".join(names[p] for p in providers)), file=stderr)
    if assume_yes:
        return True
    if not stdin.isatty():
        print("error: non-interactive lookup requires --yes", file=stderr)
        return False
    print("Continue? [y/N] ", end="", file=stderr, flush=True)
    return stdin.readline().strip().lower() in ("y", "yes")


def default_cache_path():
    base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return os.path.join(base, "sniffit-ng", "scanmap-cache.json")


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("logs", nargs="+", metavar="LOG",
                        help="priority log file(s); rotated PATH.1, PATH.2, ... are "
                             "included automatically")
    parser.add_argument("--no-rotated", action="store_true",
                        help="read only the files named, not their rotated siblings")
    parser.add_argument("-o", "--output", default="scanmap.geojson",
                        help="GeoJSON output path, or - for stdout (default: %(default)s)")
    parser.add_argument("--mermaid-dir", default=None, metavar="DIR",
                        help="write one private Mermaid diagram per UTC day to existing DIR")
    parser.add_argument("--html", default=None, metavar="FILE",
                        help="write a private self-contained offline HTML report")
    parser.add_argument("--lookup", choices=("none", "rdap", "ipwhois", "all"),
                        default="none", help="third-party lookups (default: none, offline)")
    parser.add_argument("--yes", action="store_true",
                        help="confirm the third-party disclosure non-interactively")
    parser.add_argument("--cache", default=None,
                        help="lookup cache file (default: %s)" % default_cache_path())
    parser.add_argument("--cache-ttl-days", type=float, default=30.0)
    parser.add_argument("--max-lookups", type=int, default=100,
                        help="network requests per run (default: %(default)s)")
    parser.add_argument("--min-interval", type=float, default=1.0,
                        help="seconds between requests (default: %(default)s)")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--count-threshold", "--sustained-packets", dest="sustained_packets",
                        type=int, default=20,
                        help="packet threshold for the high-count label (default: %(default)s)")
    return parser.parse_args(argv)


def main(argv=None, fetch=http_get_json, stdin=None, stderr=None,
         clock=time.time, sleep=time.sleep):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    stdin = stdin or sys.stdin
    stderr = stderr or sys.stderr
    if args.output == "-" and args.html == "-":
        print("error: GeoJSON and HTML cannot both be written to stdout", file=stderr)
        return 1
    try:
        log_paths = expand_logs(args.logs, not args.no_rotated)
        protected = {os.path.realpath(path) for path in log_paths}
        cache_path = (args.cache or default_cache_path()) if args.lookup != "none" else args.cache
        outputs = [path for path in (args.output, args.html, cache_path)
                   if path is not None and path != "-"]
        canonical_outputs = [os.path.realpath(path) for path in outputs]
        if (any(path in protected for path in canonical_outputs) or
                len(canonical_outputs) != len(set(canonical_outputs))):
            print("error: output and cache paths must differ from each other and input logs",
                  file=stderr)
            return 1
        sources, stats = parse_log(log_paths)
    except OSError as error:
        print("error: %s" % error, file=stderr)
        return 1

    enrichment = {}
    if args.lookup != "none":
        providers = ["rdap", "ipwhois"] if args.lookup == "all" else [args.lookup]
        candidates = [a for a in sources if is_lookup_candidate(a)]
        if candidates:
            if not confirm_lookup(providers, min(len(candidates) * len(providers),
                                                 args.max_lookups),
                                  args.yes, stdin, stderr):
                return 2
            cache = Cache(cache_path, args.cache_ttl_days * 86400.0)
            enricher = Enricher(providers, cache, fetch, args.max_lookups,
                                args.min_interval, args.timeout, clock, sleep,
                                lambda message: print(message, file=stderr))
            for address in sorted(candidates, key=lambda key: -sources[key]["packets"]):
                enrichment[address] = enricher.enrich(address)
            try:
                cache.save()
            except OSError as error:
                print("warning: could not save cache: %s" % error, file=stderr)

    collection = build_geojson(sources, enrichment, args.sustained_packets, stats)
    try:
        write_text_atomic(args.output, json.dumps(collection, indent=2) + "\n")
        if args.html is not None:
            write_text_atomic(args.html, build_html_report(collection))
        if args.mermaid_dir is not None:
            write_daily_mermaid(args.mermaid_dir, sources)
    except OSError as error:
        print("error writing output: %s" % error, file=stderr)
        return 1
    print_summary(collection, stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
