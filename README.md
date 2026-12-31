# Sniffit NG

## I'm impatient and want to get started right away!

From the project root, run the build script. It detects whether the required C/CMake/pkg-config and library dependencies are present, prints any missing Fedora packages and the install command, and then configures, builds, and tests a release executable:

```sh
./scripts/build-sniffit-ng.sh
```

Use `--check` first if you only want to verify the dependencies:

```sh
./scripts/build-sniffit-ng.sh --check
```

The script supports Fedora now and includes package mappings for other Linux distributions and macOS. Run `./scripts/build-sniffit-ng.sh --help` for build options.

## Executive Summary

Sniffit NG 0.2.6.5 is a lightweight terminal network monitor and packet analyzer. Watch a network interface live or open a saved capture. Sniffit groups packets into connections, shows traffic in both directions, and displays selected details about supported protocols. This can help you see whether a connection attempt received a reply and where an exchange may have stopped. It cannot prove that an application worked or determine whether traffic is malicious.

Use Sniffit NG only on systems and networks you own or have permission to monitor. Normal display shows summaries, not packet contents. Packet recording and payload viewing are separate, opt-in features with privacy checks.

Version 0.2.6 expands bounded protocol support across IPv6, non-IP Ethernet, routing and tunnel framing. It includes Ethernet and SLL link parsing, VLAN tagging, direct TCP/UDP, IPv6 extension and fragmentation handling, packet-local DHCPv6/OSPFv3/RIPng summaries, and RIP/HSRP/GLBP packet summaries. It also adds passive SSH split-banner metadata and packet-local KEXINIT summaries. LLDP, CDP, STP/RSTP, LACP, IS-IS, MPLS, IP-in-IP, VXLAN and Geneve decoders are built and tested but the application does not display them yet. Deeper route inference, live topology election correctness, inner-tunnel dispatch and TCP stream reassembly remain outside scope.

### Recent updates in 0.2.6.5

- `--update-config` rebuilds a config file from the current example and keeps your settings. See [Updating the config file](#updating-the-config-file).
- In a terminal, startup creates a missing default config and offers to repair one that does not load.

### Recent updates in 0.2.6.4

- Four UI themes: `simple` (default), `cool`, `neo` and `unicorn`. See [Themes](#themes).
- Choose one with `--theme` or the `theme` config key.

### Recent updates in 0.2.6.3

- Filter, focus and reset keys work while connection details are open, without closing them.
- Enter, `q` or `Esc` closes details; `q` or `Esc` on the list quits.
- The ARP viewer uses the same close and quit keys.

### Recent updates in 0.2.6.2

- The DEB restricts the capture programs to the `sniffit` group, as the RPM does.
- Corrected protocol support claims: several decoders are not yet shown by the application.

### Recent updates in 0.2.6.1

- Hardened builds: PIE, stack protector, FORTIFY, full RELRO and immediate binding.
- Payload logging now includes Linux cooked (SLL) and IPv6 traffic.
- CVE-2026-142748 detection now covers IPv6, including packets with a Destination Options header.
- `sudo` privileges are dropped before capture files are parsed.
- The RPM restricts the capture programs to the `sniffit` group.
- Added a fuzzer for the monitor, IPv6 reassembly and decoders.
- Fixed the package matrix script, which reported success without running its container steps.

### Recent updates in 0.2.6

- Added bounded STP/RSTP, LACP, RIP/IS-IS/HSRP/GLBP state tracking and fixed routing metadata. The tracked state is not yet displayed.
- Added LLDP/CDP and MPLS/IP-in-IP/VXLAN/Geneve decoder functions, not yet displayed by the application, plus BGP UPDATE and OSPF LSA fixed section counts.
- Added OSPFv3 Hello fixed fields and DHCPv6 relay-depth policy.
- Added target-native Debian 12/Fedora latest package matrix and a fail-closed user RPM signing script.
- Inner tunnel dispatch, live topology/route correctness, AS-path/NLRI bodies, OSPF LSA bodies and general TCP stream reassembly remain separate open work.

### Recent updates in 0.1.7

- Local outbound ICMP echo traffic is grouped into one session, with bounded echo history and direction-aware packet counts.
- TCP/23 Telnet packet hex can include a printable ASCII gutter, while control and high-bit bytes are shown as dots.
- Opt-in, packet-local CVE-2026-142748 / NemesIIS request-attempt detection is available with owner-only JSONL alert logging. Matches are labeled as suspicious or attempted activity, never as proven exploitation.
- The 0.1.7 release includes the standalone `sniffit-scancap` SQLite frontend and brings together the IPv4 monitor, ARP observer, focused service profiles, and offline analysis tools on `main`.
- Test-owned large flow and monitor fixtures are heap-backed or static-backed in ASan/UBSan builds so the focused suites exercise behavior instead of overflowing the test stack.

## Themes

Four built-in themes change colours and borders. They change nothing else: layout, keys and markers stay the same.

| Theme | Look |
|---|---|
| `simple` | The default. Your terminal's own background with plain lines. |
| `cool` | Light background, soft blues and solid block borders. |
| `neo` | Green on black; local addresses are bright and bold. |
| `unicorn` | Pink, light blue, white and yellow on plum. |

Choose one for a single run with `--theme neo`, or set `theme = neo` in the config file of `sniffit-ng` or `arpwatch-ng-tui`. `--theme` overrides the config. Themes look best on a 256-colour terminal; 8-colour terminals get a close substitute, and terminals without colour are unaffected.

The images below show the programs running on made-up traffic with documentation addresses. Your terminal's font and palette will differ.

### Connection list

![The connection list in the simple, cool, neo and unicorn themes](examples/theme-list-redacted.png)

### Connection details

![The connection details view in the simple, cool, neo and unicorn themes](examples/theme-details-redacted.png)

### ARP viewer

![The ARP viewer with a host panel in the simple, cool, neo and unicorn themes](examples/theme-arp-redacted.png)

To add a theme, add one entry to the table in `src/theme.c` and its name to `SN_THEME_NAMES` in `include/sniffit_ng/theme.h`.

## Screenshots

![Sniffit NG live connection monitor with addresses redacted](examples/main-redacted.png)

![Sniffit NG connection inspection pane with addresses redacted](examples/inspection_window-redacted.png)

### What it currently supports

- Live capture and saved pcap files on Ethernet and Linux cooked v1 (SLL) links.
- IPv4 and IPv6 connections, packet counts, traffic rates, address and port filters, and packet error counts.
- Short summaries for TCP, UDP, Telnet negotiation/control, HTTP/1.x, TLS records, DNS and mDNS/DNS-SD, DHCPv4/BOOTP and DHCPv6, NTP, SNMP, Syslog, RADIUS, TACACS+, QUIC, RTP/RTCP, ICMP/ICMPv6, IGMP, VRRP, GRE outer headers, OSPFv2/OSPFv3 fixed headers and LSA counts, bounded RIP/RIPng route-entry metadata, HSRPv1/GLBP fixed fields, and BGP fixed message/UPDATE section counts.
- mDNS on UDP/5353 is decoded by default into bounded question and resource-record summaries. TXT values are printable-sanitized and capped; regular DNS/53 TXT values remain hidden. Full mDNS packet hex requires `mdns_full_decode = true` and the shared sensitive-data decode acknowledgment. Native mDNS uses link-local multicast and does not cross subnets or VLANs without a reflector or proxy. Enterprise networks commonly restrict it; where permitted or reflected, service names and TXT metadata are visible. Capture only networks you are authorized to monitor.
- Press `5` to filter by `tcp`, `udp`, `icmp`, `igmp`, `vrrp`, `bgp`, `dhcp4`, `gre`, `ospf2`, or `all`. BGP and DHCPv4 match their transport ports; selecting them does not require each packet to contain a complete protocol message. IPv6 flows are grouped separately by family and retain family-aware endpoints and decode history.
- A terminal view with connection details, basic source/destination filters, configurable TCP/UDP priority ports, a 40-column compact fallback, and text markers for priority/local flows.
- A shared startup checklist shows enabled and disabled capture, privacy and extension settings before the TUI starts.
- Focused entry points share the same IPv4 capture, parser, flow and UI libraries: `sniffit-dns` shows DNS over TCP/UDP port 53 and mDNS over UDP/5353, `sniffit-lan` shows supported IPv4 LAN services (ICMP, IGMP, VRRP, DNS, DHCPv4, SSDP, and mDNS), and `sniffit-routing` shows BGP, GRE, and OSPFv2. `sniffit-scancap` shows scan-style probes and traceroute/echo traffic and keeps a 30-day SQLite history (see below). Version 0.1.7 also groups local outbound ICMP echo sessions, adds Telnet hex ASCII rendering, and includes opt-in CVE-2026-142748 request-attempt detection with dedicated owner-only alert logging. These profiles filter the displayed flows; they do not narrow capture or packet accounting. IPv6 base-header TCP/UDP flows, ICMPv6 Echo/NDP summaries, bounded extension-header/fragment handling, DHCPv6, OSPFv3 fixed headers and RIPng metadata are supported with synthetic/offline coverage and authorized IPv6 loopback verification. `arpwatch-ng-tui` is a separate, low-level observer for seeing which local IPv4 peers are chatting via ARP; it is not intended to merge into the IP flow view.
- UDP DNS traffic to port 53 is grouped into one session per IPv4 client/resolver pair, independent of the client's ephemeral port. The detail history retains the latest 32 decoded DNS messages in capture order and expires after five minutes without traffic.
- TCP/443 connections are grouped by the two IP endpoints and the HTTPS service port, independent of ephemeral client ports. The same flow can include repeated connections and reverse traffic; the wildcard client endpoint is shown as `*` and the session expires after five minutes without traffic. This is aggregation, not proof that connections share a TCP 4-tuple or that a connection remains established.
- UDP port 1900 is labeled SSDP as a service hint. Recognized UPnP discovery searches, announcements, and replies show the message type and discovery target (`ST` or `NT`) in flow details. The monitor does not send discovery requests or fetch advertised device URLs.
- Per-flow detail-pane security advisories for recognized cleartext or unauthenticated services, kept separate from protocol summaries.
- Not yet displayed: LLDP, CDP, STP/RSTP, LACP, IS-IS, MPLS and IP-in-IP frames produce no flow or summary, and VXLAN and Geneve appear as ordinary UDP flows. Their decoders exist and are tested but are not connected. STP, LACP, IS-IS, RIP, HSRP and GLBP state is tracked in memory and not shown.
- SSH `raw` mode retains link/IPv4/TCP headers and a bounded sanitized identification banner, but does not store or display SSH payload bytes or ASCII payload dumps.

These are summaries, not complete protocol decoders. IPv6 foundation support includes synthetic/offline and authorized loopback live validation; production IPv6 traffic and deeper routing state remain open. TCP is not reassembled across packets, so a message split between packets may be missed. HTTPS contents are not decrypted. Sniffit limits how many connections and details it keeps in memory. Multi-day use still needs longer testing.

### ARP replay and live capture

`arpwatch-ng-tui --read-pcap FILE` replays captures, while `arpwatch-ng-tui --interface DEVICE` monitors live ARP until `q`, Ctrl-C or SIGTERM. `--config FILE` is optional; when omitted, the app reads `$XDG_CONFIG_HOME/arpwatch-ng/config` if `XDG_CONFIG_HOME` is absolute, otherwise `~/.config/arpwatch-ng/config`. Set `tui = true` in the config or add `--tui` for the interactive viewer; `--hosts` prints the accumulated host table at stop and cannot be combined with the TUI. Both executables are built, installed and packaged together: the default build produces both, `cmake --build build --target apps` names them explicitly, and the RPM/DEB install both along with `share/arpwatch-ng/arpwatch-ng.conf.example`. Use that file as the configuration template. The configured absolute `log_directory` must already exist, be owned by the current user, and have no group or other permissions. Use a dedicated directory; segment names and their `.owner` markers are reserved for this tool.

Live mode requires `CAP_NET_RAW`. It opens the selected interface and installs its capture filter before dropping capture privileges; packet processing and log creation then run as the invoking user. Capture is non-promiscuous and sees only frames delivered to that interface, not arbitrary switched traffic. The filter handles untagged Ethernet and Linux cooked v1 ARP plus up to two VLAN tags; unsupported or unclassified link frames are not archived as ARP. On stop, libpcap received/drop/interface-drop counters are shown when the platform provides them. Capture and log failures are reported and stop processing. Replay under `sudo` drops to your user after opening the capture file, so `log_directory` must belong to you.

The default configuration records recognizable ARP link frames to pcap and valid Ethernet/IPv4 ARP address claims to JSONL. It skips non-ARP frames and reports link headers that are too incomplete or malformed to identify; such unclassified records cannot be attributed to ARP and are not archived. The summary distinguishes decoded, truncated, malformed and unsupported ARP packets. Logging can be disabled independently, and disabled packet logging means frames are not retained.

Default segment limits are 64 MiB for pcap and 16 MiB for JSONL, with UTC-day rotation. The shared retention limit is 1 GiB or 30 days, whichever is reached first; the size limit can shorten the retained history. Each limit, optional idle rotation and automatic deletion can be configured or disabled. Only segments with matching ownership markers are eligible for deletion. Logging errors stop processing; output files are flushed as written and synchronized when closed. One authorized live Ethernet smoke test decoded 81 ARP packets with zero libpcap-reported drops. This does not establish sustained/high-load behavior or validate every supported link type.

#### ARP behaviour analysis and viewer

`--hosts` prints a per-host table after replay or capture, and `--tui` opens an interactive viewer (an 80x18 terminal or larger) laid out like the main `sniffit-ng` view: a host table ranked with alerting hosts first, and `n` toggles a statistics block at the bottom (hidden by default). The table places the latest observed sender MAC (`QUERIER MAC`) beside the host IP; multiple observed MACs continue to raise the `mac-change` alert. During live capture, the interface's local IPv4 row is green when known; replay has no local-host color because its source does not identify the machine. MAC/IP changes are muted red on 256-color terminals (standard red fallback), scan-like `talkative`, `range-poller`, and `sweep` alerts are cyan, and baseline alerts remain yellow; alert names and row markers are also text, so color is not required. During live capture, the viewer polls capture in bounded batches on the same thread as the UI; rows and statistics update without starting a capture thread. Enter overlays a detail panel on the right of the screen (at least 60% or 68 columns wide) with the host's details and its ARP query/response timeline (newest first); inside the panel the arrow keys and `j`/`k` still choose the host, `PgUp`/`PgDn` scroll the timeline and `Home`/`End` jump to its newest and oldest packets (the title shows the visible range), `n` toggles statistics, `g`/`G` choose the first or last host, and `Enter`, `q` or `Esc` closes it; `q` or `Esc` in the host table quits. Plain `PgUp`/`PgDn` are used, so the terminal's own scrollback (`Shift+PgUp`/`Shift+PgDn`) is unaffected, and `Ctrl-L` repaints the screen. In the table `j`/`k` or arrows move, `g`/`G` jump to the ends and `q` quits. A leading `!` marks an alert and `~` an alert on a baseline host.

Alerts are observations to investigate, not proof of interference: `talkative` (many requests per minute), `range-poller` (the same few targets asked repeatedly), `sweep` (many distinct targets within a short window), `off-link` (requests for addresses outside `local_network`, which needs that setting), and `mac-change` (one IP seen with more than one MAC). Thresholds, `local_network` and the `baseline_ips` allow-list are configurable; see `arpwatch-ng.conf.example`, where a threshold of 0 disables a detector. Baseline hosts keep their alerts but rank last. Sweep detection uses fixed windows, so a sweep split across a window boundary can be missed. Memory is bounded: 256 hosts (the oldest is evicted and counted), 64 tracked targets per host, and the last 512 ARP packets for timelines. The analysis table is about 0.8 MB, so it is heap-allocated.

The ARP viewer reads `/usr/share/arp-scan/ieee-oui.txt` once when available. It shows the most-specific matching vendor beside the latest sender MAC in the host table and beside reply MACs in the detail timeline; unknown and locally administered addresses have no vendor text. The database is optional and is not distributed by this project. Vendor names may be truncated to fit the terminal and identify an assigned prefix, not an authenticated device. The compact table headings `REQS`, `REPL`, `PEAK/M`, and `SWPTGT` represent requests, replies, peak requests per minute, and peak distinct sweep targets. Values above 999999 are shown as `>999k` in the table; full counters remain in the details.

Select a connection and press Enter to see details; Enter, `q` or `Esc` closes them, so `qq` or `Esc Esc` quits. The filter, focus and reset keys keep working while details are open. Use arrow keys or `j`/`k` to move between connections. Keys `1` through `4` set source/destination address and port filters. These filters change what is displayed, not what is captured or counted. In live mode, the interface IPv4 and matching flow addresses use muted green when supported. Ports in `ui_priority` are highlighted red when either endpoint matches, including on the selected row; priority flows sort first, then by total observed bytes descending, with endpoint order as a deterministic tie-break. The default priority list is `22/tcp,23/tcp`; see the configuration section below to customize it. The local-address cue yields to priority red, while non-priority selected rows retain the normal focus highlight. See the [development plan](PLAN.md) for planned filters and protocol work.

The Sniffit frontend startup checklist defaults to four seconds and appears before live capture opens or replay begins. A spinner in the bottom row indicates the wait. Set `startup_delay_ms = 0` to suppress it, or use a value from 1 to 60000 for a timed display. Set `startup_wait_for_space = true` to wait for Space instead of a timeout; this overrides a zero delay. Space also dismisses the timed checklist early. These settings are config-only. Noninteractive or unsupported terminals skip the checklist and keep enabled-sensitive-feature warnings on stderr. Config acknowledgments and the separate recording confirmation are unchanged. The separate `arpwatch-ng-tui` uses its own startup behavior.

#### Updating the config file

A newer release never needs a config change to start: an option your file lacks uses its default. To bring a file up to date, run:

```sh
sniffit-ng --update-config
arpwatch-ng-tui --update-config
```

Add `--config FILE` for a file in another place, or `--theme NAME` to save that theme in the file. The program rebuilds the file from its current example and copies your settings into it. The previous file, including your own comments, is kept as `config.bak`. Settings it cannot use are listed and left commented out. A missing file is created.

At startup in a terminal, the programs also:

- create the default config file if there is none;
- offer to update a file that does not load, and change nothing unless you answer `y`;
- name any current options the file lacks.

Runs without a terminal never write a config file. The programs also refuse to write a file owned by another user, so run the update without `sudo`.

An acknowledgment line is never added for you. If your file has one of the older, narrower lines, you are shown the current one and asked before it is added.

#### Startup checklist settings

The checklist reflects the effective settings for this run. Config options belong in the Sniffit NG config file; command-line-only controls are not config keys.

| Checklist item | Enable with | Notes |
| --- | --- | --- |
| Payload inspection | `inspect_payloads = true` and the decode acknowledgment below | Bounded in-memory inspection; not persistent logging. |
| All packet hex/ASCII | `all_full_decode = true` and the decode acknowledgment below | May expose credentials and other private data in captured packets. |
| Telnet packet hex | `full_decode = true` and the decode acknowledgment below | May contain cleartext credentials and private data. |
| mDNS packet hex | `mdns_full_decode = true` and the decode acknowledgment below | May reveal private device and service names. |
| External plugins | `tainted_extensions = true` and the external-plugin acknowledgment below | Trusted native code; not sandboxed. |
| Payload logging | `--payload-logging` (optionally `--payload-log /absolute/path`) | CLI-only; requires interactive authorization each run. |
| Packet recording | `--write-pcap FILE` | CLI-only; requires interactive authorization each run. |
| Priority port log | `priority_log = /absolute/path.jsonl` | Also requires a nonempty `ui_priority`; records matching inbound TCP/UDP headers. |
| Raw flow metadata | `show_raw_flows = true` | Bounded metadata flows for otherwise unsupported protocols, not packet bytes. |
| Hidden protocol filters | `hide_protocol = tcp,udp,...` | Hides selected protocols from the default list without stopping capture/counting. |
| Priority text cues | Built into the flow table | Adds `P`, `L`, or `PL` text markers beside priority/local endpoints. |
| External IP lookup | `resolve_external_addr = true` | Live RFC1918 interfaces may send one request to ifconfig.io. |
| Promiscuous capture | `--promiscuous` with `--interface DEVICE` | CLI-only; may receive traffic beyond frames addressed to this host. |
| Scan database | `sniffit-scancap --interface DEVICE`, or `--scan-db /absolute/dir` with `--read-pcap` | Persistent claimed-source metadata; 30-day retention. |
| Scan packet hex | `scan_full_decode = true` and the decode acknowledgment below | scancap only; shows scan packets in hex and stores their first 64 IPv4 bytes. |

Sensitive built-in modes use one exact comment. Raw decoder modes, packet/header hex, payload display, and CVE request inspection are covered by the same acknowledgment:

```ini
## User acknowledges built-in decoding, raw headers, payload display, packet bytes, and CVE request inspection may expose sensitive data and is authorized for this network.
```

External native plugins use a separate trust acknowledgment because they are executable code, not captured data:

```ini
## User acknowledges external decoder plugins are trusted native code and may inspect all captured packet data.
```

Flow details label `SYN ONLY / NO PAYLOAD` while every observed packet in a TCP flow is a header-only SYN. The marker clears as soon as a non-SYN packet or payload is observed. It describes only packets seen by this capture so far; it does not prove that a connection was rejected or establish remote identity.

This repository is licensed under the Apache License 2.0; see [LICENSE](LICENSE). Copyright 2026 Sonik Bhoom. This license applies to this successor repository only; it does not relicense the separate `sniffit-legacy` tree or third-party components. It does not grant authorization to monitor any system or network.

## Build and test

Requirements: C17 compiler, CMake 3.16 or newer, pkg-config, and libpcap, ncursesw, libcurl, and SQLite development files.

`scripts/build-sniffit-ng.sh` checks for these by capability rather than by version: it looks for commands and pkg-config modules. It lists anything missing with this platform's package names and install command, then configures, builds and runs the tests. It never installs packages itself. Use `--check` to only report prerequisites. `--sanitize`, `--package`, `--build-type` and `--build-dir` are also available; see `--help`. Package mappings are verified on Fedora. Debian/Ubuntu names match the Debian 12 package matrix. openSUSE, Arch, Alpine and macOS (Homebrew) are mapped but untested; list them with `--list-platforms`.

Manual build:

```sh
cmake -S . -B build -DSNIFFIT_NG_ENABLE_SANITIZERS=ON
cmake --build build --target apps
ctest --test-dir build --output-on-failure
./build/sniffit-ng --help
./build/sniffit-ng --read-pcap capture.pcap
./build/sniffit-ng --inspect-pcap capture.pcap
sudo ./build/sniffit-ng --interface lo
```

The Clang and GCC package suites register 37 tests. They pass with 36 runnable tests and the live loopback test skipped when capability is unavailable. The capability-enabled non-sanitized loopback probe passed 1/1 and observed both generated IPv4 and IPv6 UDP packets on lo; a capability-enabled dual-stack loopback run exercises both IPv4 and IPv6 probes separately. The loopback test now checks both IPv4 and IPv6 probes when capability is available. Live loopback verification is not replaced by synthetic or replay tests.

`--inspect-pcap FILE` prints packet-by-packet capture lengths, timestamps, supported link-layer source metadata, IPv4 endpoint claims, TCP flags, and hexadecimal IPv4/TCP headers. It does not print packet payloads. The IPv4 source is not authenticated; Ethernet source addresses identify only the local link, and Ethernet pcaps do not record ingress versus egress direction. Linux cooked v1 records include their packet-type direction when available. TCP checksum values are shown but not validated. This is an offline diagnostic mode and does not alter or restart a live capture.

For repeatable long-running memory and load checks, see the [stability-testing procedure](docs/stability-testing.md).

To record packets from an offline replay or live interface to a new pcap file, use `--write-pcap FILE`. Since a pcap retains complete packet contents, recording requires the interactive privacy/authorization acknowledgment. The file is created exclusively with owner-only permissions; existing files and symlinks are rejected. Live output is opened only after capture privileges are dropped.

```sh
./build/sniffit-ng --read-pcap input.pcap --write-pcap output.pcap
sudo ./build/sniffit-ng --interface lo --write-pcap loopback.pcap
```

### Security hardening

GCC and Clang builds enable PIE and stack protection, plus stack-clash and control-flow protection where the compiler supports them. Linux builds also use full RELRO, immediate binding and a non-executable stack. Optimized builds without sanitizers or fuzzers add `_FORTIFY_SOURCE=3`. `-DSNIFFIT_NG_ENABLE_HARDENING=OFF` turns off the project's hardening flags. CI checks the packaged binaries for PIE, immediate binding, RELRO and a stack canary; it does not check FORTIFY or stack permissions.

### Fuzzing

With Clang/libFuzzer installed, build both fuzzers and run a short smoke pass:

```sh
cmake -S . -B build/fuzz -DCMAKE_C_COMPILER=clang \
	-DSNIFFIT_NG_BUILD_PACKET_FUZZER=ON -DBUILD_TESTING=OFF
cmake --build build/fuzz --target fuzz_packet fuzz_pipeline
./build/fuzz/fuzz_packet -runs=20000 -max_len=2048
./build/fuzz/fuzz_pipeline -max_total_time=300 -max_len=4096 -dict=tests/fuzz_pipeline.dict
```

`fuzz_packet` tries raw inputs and structured IPv4/IPv6 frames over Ethernet/SLL, including TCP, UDP, ICMP, IGMP, VRRP, extension headers and fragment metadata. `fuzz_pipeline` feeds packet sequences through the monitor, IPv6 reassembly, state tracking and decoders, and calls the decoders the application does not yet use directly. CI runs it for 60 seconds. BGP, OSPF and SSH coverage is still low. Use a persistent corpus and longer runs for sustained fuzzing.

### Live capture permissions

Live capture uses non-promiscuous mode by default. Request promiscuous capture explicitly with `--promiscuous`. On Linux, capture can use a protected, root-owned installation with `CAP_NET_RAW` instead of running the whole program as root:

```sh
getent group sniffit >/dev/null || sudo groupadd --system sniffit
sudo usermod -aG sniffit "$USER"   # log in again to take effect
sudo chgrp sniffit /usr/local/bin/sniffit-ng
sudo chmod 750 /usr/local/bin/sniffit-ng
sudo setcap cap_net_raw+p /usr/local/bin/sniffit-ng
getcap /usr/local/bin/sniffit-ng
/usr/local/bin/sniffit-ng --interface lo
```

The RPM does this for you, as does the DEB from 0.2.6.2; only add yourself to the group:

```sh
sudo usermod -aG sniffit "$USER"   # log in again to take effect
```

It installs `sniffit-ng`, `sniffit-dns`, `sniffit-lan`, `sniffit-routing`, `sniffit-scancap` and `arpwatch-ng-tui` as `root:sniffit`, mode `0750`, with `CAP_NET_RAW`. Users outside the group cannot run them, including for offline replay. Manual installs set no permissions or capabilities.

Replaying or inspecting a capture under `sudo` opens the file, then drops to the invoking user before reading any packet, so a root-only capture stays readable. Output files are created as that user. A direct root login has no user to drop to: Sniffit warns and continues. Run offline analysis as a regular user where you can.

Sniffit uses that capability only while opening the capture source, then drops it before processing packets or entering the terminal view. Never set capabilities on a binary that ordinary users can modify. Promiscuous capture may need additional privileges. Only Ethernet and Linux cooked v1 (SLL) are supported currently. In live mode, the title bar shows the selected interface and its IPv4 address when available.

### RPM and DEB Packages

On Linux, CPack generates RPM and DEB packages from the install rules. Build a non-sanitized release tree with tests disabled, then invoke the `package` target:

```sh
cmake -S . -B build/release -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build/release --target package
```

For a disposable Debian 12/Fedora latest package matrix, run `scripts/test-package-matrix.sh --all`. Artifacts stay under `~/sniffit-private/package-matrix/`; use `--debian12` or `--fedora` to run one target. Packages are written to `build/release/packages/` and include the Apache-2.0 license text. RPM signing is off by default. To inspect tooling and existing secret keys, run `scripts/sign-rpm-package.sh --check-only`. To sign a package, use `scripts/sign-rpm-package.sh --package FILE.rpm --key KEY_ID`; the script prompts for confirmation and verifies `rpm --checksig` after signing. When a release signing key and `rpmsign` are available, set `SNIFFIT_NG_RPM_SIGNING_KEY` and run `scripts/sign-rpm-package.sh --package build/release/packages/sniffit-ng-VERSION-x86_64.rpm`; the script refuses to sign without the key, tooling or secret key. Runtime dependencies are declared/discovered by CPack. The RPM and DEB set capture permissions as described above. Never assign `CAP_NET_RAW` to a developer-writable executable. Review the license and package dependencies before redistribution.

## Privacy and Ethical Use

Only monitor systems and networks you own or are explicitly authorized to inspect. Respect consent and applicable law. Collect only what you need, protect any saved data, set a retention period, and delete it when it is no longer needed.

External address lookup is off by default. To opt in, add `resolve_external_addr = true` to the config file. If the selected live interface has an RFC 1918 IPv4 address, Sniffit makes one HTTPS request to `https://ifconfig.io/ip` at startup and shows the returned address in the title bar. The service can observe your public network address. No request is made for offline replay, public interface addresses, or when the setting is absent or false. If the lookup fails, monitoring continues with local interface information only.

By default, built-in flow summaries and protocol details do not display packet contents. A researcher-supplied raw extension can emit sensitive information, so treat its output as potentially sensitive. Full-packet recording and built-in payload viewing are separate, opt-in features.

Do not use Sniffit NG or an extension to bypass encryption or access controls. Circumvention may violate applicable law, including anti-circumvention provisions of the U.S. DMCA (17 U.S.C. 1201); laws, exceptions, and exemptions vary by jurisdiction and circumstance. This project is not legal advice. See the [U.S. Copyright Office DMCA information](https://www.copyright.gov/dmca/).

This policy has not had a qualified legal review.

A pcap file can contain complete packet contents. `--write-pcap FILE` therefore requires an interactive privacy and authorization acknowledgment. Sniffit creates a new owner-only file and refuses to overwrite an existing file. Live recording starts only after capture privileges have been dropped.

Payload logging is disabled by default. On replay or live capture, `--payload-logging` writes the payload bytes of IPv4 and IPv6 packets on Ethernet and SLL links as hexadecimal. Fragmented datagrams are not reassembled for this log, and some fragments are omitted without being counted. Use `--payload-log PATH` to choose a new output file. Sniffit asks for an interactive acknowledgment, creates the file exclusively with owner-only permissions, and fails closed if no terminal is available. Protect the file and delete it according to your retention policy.

### Optional ICMP Echo Samples

Connection summaries and protocol details work without payload inspection. `--inspect-payloads` enables sanitized ICMP Echo samples in the details view. Samples stay in memory: at most 16 records per connection and 256 payload bytes per record. Longer payloads are truncated with their original size shown. This feature does not write payload data to disk. It is disabled by default and requires this active acknowledgment comment in the config file:

```ini
inspect_payloads = true
## User acknowledges built-in decoding, raw headers, payload display, packet bytes, and CVE request inspection may expose sensitive data and is authorized for this network.
```

The config is read from `$XDG_CONFIG_HOME/sniffit-ng/config` or `~/.config/sniffit-ng/config`. Use `--config FILE` to select another file. The `--inspect-payloads` option also requires the same built-in decode acknowledgment. Missing acknowledgment fails closed. The single acknowledgment covers all sensitive built-in modes, while payload logging and pcap recording each require their separate per-run interactive confirmation.

`all_full_decode = true` enables packet hex and a printable ASCII gutter for accepted IPv4 and IPv6 flows across the supported decoders. It is off by default and requires the exact active acknowledgment comment:

```ini
all_full_decode = true
## User acknowledges built-in decoding, raw headers, payload display, packet bytes, and CVE request inspection may expose sensitive data and is authorized for this network.
```

The view can reveal credentials, headers, message contents and other private data. It retains up to eight recent complete captured frames globally in memory, shared with the existing Telnet, mDNS and scan packet views; each record stores at most 65,535 bytes. Records may be evicted by traffic from other flows. New all-flow retention excludes fragmented, malformed and truncated packets; separately enabled existing views retain their documented behavior. Flow display filters and service profiles do not limit which accepted flows are retained. The option itself does not write packets to disk; independently enabled recording or scan-database options retain their own behavior. `PgUp`/`PgDn` scroll the detail history, `Home`/`End` jump to its beginning/end, and `Ctrl-L` requests a full detail-screen repaint.

ASCII rendering substitutes dots for control and high-bit bytes. It is a packet-byte view, not TCP stream reassembly or decryption: TLS, SSH and other encrypted traffic remain encrypted, although unencrypted handshake or metadata bytes may be readable.

`full_decode = true` is a separate opt-in for the Telnet flow detail pane. It retains at most eight complete captured TCP/23 frames in memory and shows the latest matching frame as offset-based hex with a printable ASCII gutter, including link, IP, TCP, and payload bytes. Non-printable bytes are displayed as dots in the ASCII gutter. It does not write packet bytes to disk. Captured bytes can still be decoded into cleartext credentials or private data, so enabling it requires this exact active comment:

```ini
full_decode = true
## User acknowledges built-in decoding, raw headers, payload display, packet bytes, and CVE request inspection may expose sensitive data and is authorized for this network.
```

For UDP flows with either endpoint on port 5353, enable the independent raw hex view in the config:

```ini
mdns_full_decode = true
## User acknowledges built-in decoding, raw headers, payload display, packet bytes, and CVE request inspection may expose sensitive data and is authorized for this network.
```

Press Enter on the UDP flow to see the latest retained frame. The Telnet, mDNS, scan and all-flow packet views share the eight-frame in-memory limit. The mDNS view selects by port, not by inspecting the payload, and does not retain fragmented UDP packets.

### CVE tooling

The 0.1.7 packet detector implements CVE-2026-142748 / NemesIIS request-attempt detection. CVE-2026-105519 (active IIS path-equivalence RCE) is reserved as a separate, evidence-gated detector in `CVE-PLAN.md`; generic IIS path anomalies are not labeled as that CVE until a verified packet signature exists.

Enable CVE-2026-142748 detection with `enable_cve_2026_142748_detection = true` and the exact acknowledgment below. It is default-off and examines bounded packet-local HTTP request targets on TCP/80 over IPv4 and IPv6; a request split across TCP segments or IP fragments can be missed. Normal TLS application data on TCP/443 remains encrypted and is not inspected. A match is labeled `suspicious` or `attempt`, not successful exploitation. Host-side Windows 4663, ASP.NET compilation, and YARA correlation remain separate from network evidence.

```ini
enable_cve_2026_142748_detection = true
## User acknowledges built-in decoding, raw headers, payload display, packet bytes, and CVE request inspection may expose sensitive data and is authorized for this network.
cve_detection_log = /absolute/private/path/cve-2026-142748.jsonl
```

The optional alert log is owner-only, rotates by the configured priority-log limits, omits request URLs and payloads, and coalesces equivalent source/flow/evidence alerts for 60 seconds. A log write failure disables that logger without stopping capture. Source addresses are unauthenticated packet claims.


`sniffit-scancap` is a receive-only frontend that shows only scan-style IPv4 traffic. It covers TCP SYN, FIN, NULL and XMAS probes; SYN+FIN and SYN+RST flag combinations; ICMP echo, timestamp and address-mask messages; ICMP time-exceeded and unreachable messages, including the quoted original header; and UDP traceroute probes to ports 33434-33534. A SYN flow leaves the view once it carries TCP payload. ICMP is shown even when `hide_protocols` hides it elsewhere. The flow detail shows a header decode for each packet: TTL with initial-TTL and hop estimates, IP ID, DF, TCP flags, window and options, ICMP id/sequence or quoted header, and a stack fingerprint. These are heuristics about unauthenticated source claims, not identification.

Live capture records to SQLite under `<priority_log directory>/scancap/`. If `priority_log` is not set, it uses `${XDG_STATE_HOME:-~/.local/state}/sniffit-ng/scancap/`. The directory must be owned by you with mode 0700, and files are 0600. Each UTC day has its own `scancap-YYYYMMDD.sqlite3` file. Raw observations are kept for 7 days, and daily per-source aggregates and the shared `scancap-index.sqlite3` for 30 days. Packets whose source is the interface's own IPv4 are not recorded. Each day file stops adding raw rows at 256 MiB; aggregates continue. Recording is limited to 2000 observations per second. If the database fails, recording stops but capture continues, and the summary on exit reports the failure. Replays record only with `--scan-db /absolute/dir`, so fixtures never mix with live history.

The index correlates claimed sources over weeks. It logs a `fingerprint_change` event when a source shows a new fingerprint within the same protocol class. It logs a `hop_change` event when its hop estimate moves by more than one. It logs a `fingerprint_match` event when a new source shares a fingerprint already seen from 1-15 other sources; more widely shared fingerprints are treated as common stacks. Assemble and report offline:

```sh
sniffit-scancap-assemble --report                     # report only, default directory
sniffit-scancap-assemble --dir DIR --output scan.sqlite3 --report
```

The assembler opens inputs read-only and creates the output owner-only. Its 7- and 30-day windows count back from the newest day file. Packet hex and stored packet heads require:

```ini
scan_full_decode = true
## User acknowledges built-in decoding, raw headers, payload display, packet bytes, and CVE request inspection may expose sensitive data and is authorized for this network.
```

The flow detail panel uses built-in service labels first, then the operating system's TCP/UDP services database (typically `/etc/services` on Linux). A local entry such as `my-device 45678/udp` labels an otherwise unmapped UDP port. These labels are port hints, not proof of what the packet contains.

The UI marks the mode as active and labels source IPs as unauthenticated claims. Only packets accepted by the bounded packet parser are associated with flows; malformed or genuinely truncated packets are not retained for this view. Ethernet has no direction field; Linux cooked v1 provides its packet type and local-link source metadata. These fields clarify what this host captured but cannot cryptographically prove the remote origin. The in-memory history is capped at eight frames and each frame at 65,535 captured bytes; larger records show a storage-limit note.

Rows also show text markers independent of terminal colors: `P` for a configured priority flow, `L` for a flow with a local endpoint, and `PL` when both apply.

Set `ui_priority` to a comma-separated list of protocol-qualified ports, for example `ui_priority = 22/tcp,23/tcp,53/udp`. It defaults to `22/tcp,23/tcp`; accepted protocols are TCP and UDP, and ports must be in the range 1-65535. A flow matching either endpoint is always highlighted red, including when selected. Priority flows sort before other flows; within each group, flows with more total observed bytes sort first, with endpoint order as the deterministic tie-break. Set `ui_priority =` to disable priority ports.

Set `hide_protocol` to a comma-separated list of `tcp`, `udp`, `icmp`, `igmp` and `vrrp` to leave those protocols out of the default flow list, for example `hide_protocol = icmp,igmp`. It defaults to `icmp` because ICMP flows consume a lot of terminal space. Hidden protocols are still captured and counted, and selecting one with the protocol filter shows it; choosing `all` shows every protocol, including hidden ones; `r` (reset) restores the configured hiding. Traffic of any other protocol is never hidden. Set `hide_protocol =` to hide nothing.

### Priority-port log and scan map

Set `priority_log = /absolute/path.jsonl` to append one JSON line for every TCP/UDP packet (first fragment, IPv4) sent by a remote host to a local `ui_priority` port. It is off by default, and is also written in replay mode (without address filtering). The file is created owner-only (0600), symlinks and files with group/other access are rejected, and a write failure stops capture. Each packet is logged, so busy sessions produce large files; the log is therefore rotated automatically when it reaches `priority_log_max_mb` (default 10) or when the UTC day changes, keeping `priority_log_keep` (default 7) rotated files named `PATH.1` (newest) to `PATH.N`. Rotated files stay owner-only, and pass them all to the analyzer. Example line:

```
{"ts":"2026-11-01T21:12:05.959Z","proto":"tcp","src":"203.0.113.9","sport":40000,"dst":"192.0.2.10","dport":22,"flags":"S","len":40}
```

Each new priority-log run writes a random session ID, a live/replay start record, and a close record with wall-clock end time and monotonic elapsed milliseconds. Packet records repeat the session ID, start time and source so retained packets remain attributable after rotation. Duration describes the logger run, not the timestamp span of an offline pcap. Crashes, interrupted writes, and retention can leave boundaries missing; older logs have unknown session IDs. Rotation still deletes files beyond the configured retention limit, so export and retain logs separately if longer history is needed.

Analyze selected logs with `sniffit-ng-scanmap LOG... -o map.geojson` (installed by the package; `scripts/sniffit-ng-scanmap.py` in the source tree). Rotated files (`LOG.1`, `LOG.2`, ...) are included automatically; use `--no-rotated` to read only the named files. `--html report.html` adds a self-contained offline map, day filter, source table and collection-run table. `--mermaid-dir DIR` creates a Mermaid diagram for each UTC day in an existing directory, linking observed source IPs to their days and run IDs; existing diagram files are not overwritten. GeoJSON, HTML and Mermaid files are mode 0600. Choose a private output directory; HTML and GeoJSON output paths can overwrite existing files but must not match input logs or each other. Map geography uses public-domain Natural Earth land data; no online map tiles or external scripts are loaded.

The analyzer labels sources `high-count` or `low-count` based only on packet count (`--count-threshold`, default 20), not whether traffic was a scan. By default it makes no network requests, so locations are unavailable unless enrichment is supplied. `--lookup rdap|ipwhois|all` sends public source IPs to rdap.org and/or ipwho.is after a confirmation (`--yes` to skip), with caching, rate limiting and `--max-lookups`. Source addresses are unauthenticated and may be spoofed, shared or reassigned; matching IPs across runs does not establish a single host. Geolocation is approximate, and an absent observation does not establish that traffic stopped. The report's addresses and third-party data may be sensitive.

### Decoder Modes and Extensions

`show_raw_flows = true` adds bounded metadata flows for protocols without a built-in summary; it does not display packet bytes. The decoder-mode keys are `icmp`, `igmp`, `tcp`, `http`, `dns`, `tls`, `tacacs`, `syslog`, `udp`, `dhcp4`, `snmp`, `ntp`, `quic`, `rtp`, `rtcp`, `radius`, `vrrp`, `telnet`, and `ssh`. Decoder keys accept `simplified` or `raw` for the currently dispatched modules. Raw modes, packet/header hex, CVE request inspection and payload display all use the single decode acknowledgment above. Modes default to `simplified` and are selected at runtime through config. For TCP/22, `ssh = raw` displays validated IPv4 and TCP header bytes as hex in flow details, including options; it does not retain or display payload bytes, decode SSH messages, or decrypt traffic. Header records use the existing bounded per-flow decode history. Researcher-supplied HTTP and protocol extensions require `tainted_extensions = true` plus the external-plugin acknowledgment; native extension code is trusted, in-process and not sandboxed. `show_raw_flows` and ordinary built-in simplified summaries do not require either acknowledgment. When a recognized service has a cleartext or unauthenticated risk, the flow detail pane presents a bounded security advisory separately from decoded protocol summaries. Examples include HTTP, DNS, Telnet, NTP, ICMP, SNMPv1/v2c, and RADIUS. Advisories describe protocol or service risks, not the security of every deployment.

For TCP/22, simplified decoding recognizes one packet-local SSH identification line when it contains a valid `SSH-<major>.<minor>-<software>` banner, including bounded pre-banner text. A bounded per-flow prefix joins printable banner fragments across consecutive server packets for the raw/header detail view. Packet-local `SSH_MSG_KEXINIT` packets summarize KEX and host-key name lists. General TCP stream reassembly, encrypted payload interpretation and credential extraction remain out of scope. `ssh = raw` additionally retains only bounded IPv4 and TCP header bytes for a separate header-only flow detail view. It does not retain or display SSH payload bytes or infer usernames or credentials.

For TCP/23, the simplified Telnet summary decodes packet-local IAC commands, WILL/WONT/DO/DONT negotiations, recognized option names, and subnegotiation option/length. It omits login text and all subnegotiation values, which may contain credentials, terminal identifiers, or environment data. It does not reassemble TCP streams; split Telnet commands are marked incomplete or may require later packets to interpret.

Researchers can provide a source file at build time with `-DSNIFFIT_NG_CUSTOM_PROTOCOL_DECODER_SOURCE=/path/to/decoder.c`. It must implement `sn_protocol_decode_extension` from `include/sniffit_ng/protocol_decode_extension.h`. The callback receives a read-only, length-bounded IPv4 packet view and returns bounded text that the core sanitizes before display. This is static linking, not a sandbox: compiled extensions can inspect packet data and run with the process user's privileges. The separate built-in payload-inspection setting does not constrain researcher extensions. No researcher decoder or exploit code is included in this project.
