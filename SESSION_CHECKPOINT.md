# Session Checkpoint

Date: 2026-10-11
Project: `/home/sonik/src/sniffit/sniffit-ng`
Branch: `main`
Remote: `https://github.com/sonikbhoom/sniffit-ng.git`

## Current State

- Successor repository is independent at `/home/sonik/src/sniffit/sniffit-ng`; legacy application files are under `/home/sonik/src/sniffit/sniffit-legacy`. Do not edit the legacy tree as part of successor work.
- Ethernet and Linux cooked v1 (SLL) IPv4 capture/parsing are supported. Other link types are rejected until implemented and tested.
- The live NTP check on `ppp0` was confirmed in the curses monitor: one request/reply flow, NTPv4 client/server metadata, stratum 2, server precision -25, and reference ID `84f60be9`. `ntpdate -4 -q time.nrc.ca` also succeeded without adjusting the system clock.
- Active bounded metadata decoders: TCP, packet-local HTTP/1.x, DNS over UDP/TCP, DHCPv4/BOOTP, generic UDP, NTP, SNMP, TLS record metadata, QUIC header metadata, RTP/RTCP, Syslog, RADIUS, TACACS+, ICMP, IGMP, and VRRP.
- HTTP built-in summaries omit paths, cookies, authorization, and bodies. Optional native HTTP/protocol callbacks are included at build time and selected by per-module runtime decoder config. Both callbacks require `tainted_extensions = true` for every protocol; the flag is explicit opt-in, not a sandbox. Built-in decoders/raw IPv4 metadata need no taint opt-in. Default extension implementations are no-ops. No built-in full packet/body dump is enabled.
- ICMP Echo payload bytes remain separately gated by the exact config acknowledgment and bounded in-memory history. Persistent payload logs and pcap recording require interactive authorization; outputs are exclusive mode 0600.
- Pcap recording via `--write-pcap FILE` preserves link type, caplen/wire length, and timestamps for Ethernet/SLL; existing paths and symlinks are rejected.
- Remaining protocol source files are inert placeholders, not active decoders or runtime plugins. See the protocol backlog in `PLAN.md`.
- README now warns against bypassing encryption/access controls, links the U.S. Copyright Office DMCA information, and states that it is not legal advice. A qualified legal-review TODO is in both README and the canonical plan.
- `PLAN.md` records the Oct 11 architecture review. Scanner tracking with external WHOIS/geolocation is not approved by the assessment; recommendation is to drop it as written. Broad routing/tunnel decoder work, stream reassembly, legacy compatibility, and dump output are deferred pending concrete needs. Packet generation is out of scope: the application remains receive-only, and its test harnesses may generate only their own loopback traffic. Reconsider application packet generation only after a concrete authorized test-network use case is documented and explicitly approved.
- Resource design is bounded (256 flow slots, 128 monitor events, bounded per-flow histories; saturating counters). Idle-flow expiry is packet-driven, so stale flows may remain visible during silence. Multi-day stability is not established.
- UI retains curses list/detail/filter/rate workflows, keyboard navigation, and a monochrome fallback. It requires at least 80x18; text equivalents for local/priority color cues, narrow-terminal behavior, screen-reader support, and low-vision usability remain open TODOs.

## Validation

- Full `build/live` CTest suite: 18 passed; live-loopback test skipped because this test runner lacks `CAP_NET_RAW`.
- Full ASan/UBSan `build/ci` CTest suite: 18 passed; live-loopback test skipped because this test runner lacks `CAP_NET_RAW`.
- `build/live` and `build/ci` rebuilt successfully after making both native decoder hooks taint-gated.
- Pcap writer tests round-trip Ethernet and SLL frames and verify permissions/no-overwrite behavior.
- Clang/libFuzzer parser target completed a 5,000-run smoke pass over the Ethernet/SLL IPv4 parser without a fault; this is not sustained corpus-backed fuzzing.
- Linux PTY curses interaction test passes.
- Live NTP traffic was observed on `ppp0` with tcpdump and decoded by Sniffit NG after adding SLL support.
- Focused decoder regressions verify neither native callback runs without `tainted_extensions`, and both can run with opt-in; built-in summaries and service advisories remain available without it.
- Diagnostics on `src/protocol_decode.c` and `tests/test_protocol_decode.c` reported no errors; `git diff --check` passed.
- After relocation, fresh `build/relocated-live` and `build/relocated-ci` trees configured and built successfully; each full suite passed 18 tests with the live-loopback test skipped for missing `CAP_NET_RAW`. Pre-relocation CMake build trees were left untouched and retain their old absolute source-path caches.

## Next Work

1. Keep packet generation out of scope; reconsider it only if a concrete authorized test-network need is documented and explicitly approved.
2. Restart and complete a multi-day soak. The planned soak failed when the terminal application crashed; the old test data was removed, so its coverage and failure details cannot be recovered and it is not evidence of stability. Record the exact build/config, process restarts, resource samples, and crash/UI logs on the new run; decide whether idle-flow expiry needs a timer independent of packet arrival.
3. Expand corpus-backed fuzzing, malformed-pcap coverage, privilege/capability testing, and accessibility/PTY coverage.
4. Prioritize terminal accessibility (text cues, narrow layouts, monochrome/low-vision behavior) and validate before making broad accessibility claims.
5. Decide on a project license and obtain qualified legal review before broad distribution.
6. Consider IPv6 parser support as the next protocol foundation; defer broad routing/tunnel coverage and TCP reassembly until concrete use cases justify their complexity.
7. Revisit scanner tracking, external enrichment, legacy CLI compatibility, and summary/dump modes only against explicit user needs and privacy requirements. The current recommendation is to drop automatic third-party scanner enrichment.
8. Complete CPack RPM/DEB install/remove checks before packaging for distribution.

## Recovery Files

- `SESSION_TRANSCRIPT_2026-10-10.jsonl` is a local copy of the Copilot chat transcript and is excluded from Git because it may include private conversation and machine/network details.
- Do not stage or publish the raw transcript without explicit review and consent.

## Handoff Checkpoint — 2026-10-11 (historical; superseded by the 2026-11-01 checkpoint below)

The user paused work for today. Do not continue implementation, rebuild, run capture, or roll back unless they ask to resume. They may later request a rollback to the last state where Telnet decode presentation was working; no commit or clean rollback point has been created, so preserve all current edits and identify the desired baseline before reverting anything.

### Current Issue

- The user reports that the Telnet `FULL DECODE` view is still missing its five explanatory lines and that SSH still does not visually match Telnet. Treat both reports as unresolved; do not claim the live UI is fixed based only on PTY fixtures.
- The reference `examples/telnet.png` shows the five lines: `FULL DECODE` capture metadata, local-link address, packet claims/flags, unauthenticated-source caveat, and the hex-purpose line.
- `src/ui.c` currently has a dedicated Telnet full-frame renderer and a separate SSH header-only renderer. SSH uses the `FULL DECODE` heading and should show link/IP/TCP headers only. The user says observed behavior is still broken; live output has not been reproduced safely in this session.
- The active default config is `/home/sonik/.config/sniffit-ng/config` (`XDG_CONFIG_HOME` was unset when checked); it contains `full_decode = true`, `telnet = raw`, and `ssh = raw`. Configuration mode is not the apparent cause.
- The PTY fixture was changed to send a generated TCP/22 frame through `sn_monitor_process` rather than manually seed the SSH record. Its last focused run passed, and the last full CTest run before the latest `decode_ssh.c` edit passed 18 tests with `capture_live_loopback` skipped by its permission gate.

### Current Worktree / Validation

- The worktree is intentionally dirty across the SSH implementation, monitor/UI, tests, build metadata, README, and flow changes. `1-day-logging.md` and `src/decode_ssh.c` are untracked. Preserve these and other user edits; do not use blanket checkout/reset operations.
- The user indicated that `src/decode_ssh.c` changed after the last request. Its current contents include the token `&&qq` in the SSH port check between the source-port and destination-port comparisons. Do not overwrite this edit; inspect with the user when resuming. No build or tests have run after that observed change, and the last passing binary is therefore not proof that the current source builds.
- Last full build path: `build/relocated-live/sniffit-ng`. A rebuild may clear `CAP_NET_RAW`; no live capture was performed as part of this checkpoint.
- Prior PTY assertion failures generated SIGABRT messages during test iteration. The test PTY checks are assert-based; disable core creation in the test shell (`ulimit -c 0`) when resuming focused runs if desired. No core files were found in the workspace.
- Screenshots in `examples/` are local reference assets; leave them unmodified and unpublished.

## REMINDER: Remove the Performance Monitor When Done (installed 2026-10-12)

A root cron job samples every `sniffit-ng` process (CPU, memory, fds, host load) into `/var/log/sniffit-ng-perf/perf.csv`. It runs unattended, so remove it once the measurement run is finished.

1. Review results first: `sudo SNIFFIT_NG_PERF_DIR=/var/log/sniffit-ng-perf /usr/local/sbin/sniffit-ng-perf.sh summary`. Copy `perf.csv*` elsewhere if the data should be kept.
2. Stop sampling: `sudo rm /etc/cron.d/sniffit-ng-perf`
3. Remove the root-owned script: `sudo rm /usr/local/sbin/sniffit-ng-perf.sh`
4. Remove logs and state (root-only, includes rotated files): `sudo rm -rf /var/log/sniffit-ng-perf`
5. Verify nothing remains: `ls /etc/cron.d/sniffit-ng-perf /usr/local/sbin/sniffit-ng-perf.sh /var/log/sniffit-ng-perf` should report "No such file or directory" for each.
6. Optional: delete `scripts/sniffit-ng-perf.sh` from this repo, or keep it for future runs.

Re-installing after a script change needs `sudo install -o root -g root -m 0755 scripts/sniffit-ng-perf.sh /usr/local/sbin/sniffit-ng-perf.sh`.

## Checkpoint — 2026-11-01

Supersedes the 2026-10-11 handoff: the dirty worktree described there was committed and published, and work has resumed.

### Repository State

- `main` at `6c9aaa2`, in sync with `origin/main` (`https://github.com/sonikbhoom/sniffit-ng.git`). The work in progress in the Oct 11 handoff (SSH decoder `src/decode_ssh.c`, decoder modes, monitor/UI changes, `scripts/sniffit-ng-perf.sh`, `1-day-logging.md`) landed in `c564904`. The stray `&&qq` token noted earlier is no longer present in `src/decode_ssh.c`.
- `c564904`: UDP DNS flows between the same address pair now share one long-lived flow (client port shown as `*`, 32 retained decoded messages, 5 minute idle window, `dns_session` flow flag), plus `.github/copilot-instructions.md`. `struct sn_monitor` is about 5 MB and `struct sn_flow` about 13 KB, so never place a monitor on the stack (the capture pipeline test heap-allocates it).
- `6c9aaa2`: new `hide_protocol` config key (default `icmp`; accepts `tcp`, `udp`, `icmp`, `igmp`, `vrrp`; `hide_protocol =` hides nothing). Hidden protocols are omitted from the default list. Key `5` with a protocol shows only it, with `all` shows every protocol including hidden ones, and `r` (reset) restores the configured hiding. The Telnet full-decode title is `FULL DECODE`; the PTY test was updated to match.
- Validation: `build/` full CTest 19 tests, 18 passed, live-loopback skipped without `CAP_NET_RAW`.

### Multi-Machine Source Management

- The long-term stability test machine `tomahawk` had a working copy at `22b0cd0` with uncommitted edits. An rsync copy was analyzed at `~/src/sniffit/sniffit-ng-tomahawk`. Its modified files were either identical to `c564904` or older versions of files since rewritten, so nothing there needs preserving except one `PLAN.md` row (the continuous detail-window refresh and new-session ranking task, now in `PLAN.md`).
- To update tomahawk safely: `git stash push -u -m tomahawk-pre-pull`, then `git pull --ff-only`. Do not `git stash pop`; it conflicts and would reintroduce the older DNS/history code.
- The performance monitor reminder above still applies on any machine where the cron job was installed.

### Next Work

Items 1-8 in the earlier Next Work list remain open, plus the new `PLAN.md` interface task for continuous detail-window refresh with prompt second-priority placement of new sessions. Resolve the Oct 11 Telnet/SSH full-decode appearance issue against the live UI before treating it as fixed.

## Checkpoint — 2026-11-09 (arpwatch-ng-tui)

### Repository State
- Branch `arpwatch-ng-tui` at `7f92fdb`, pushed to `origin/arpwatch-ng-tui`; `main` is unchanged at `23cca11`. Sessions 1 and 2 of the plan (bounded ARP decoder; offline replay with rotating packet/address logs) are committed. No live ARP capture and no TUI exist yet.
- Validation at the last code change: ASan/UBSan and GCC Release each passed 21 tests; the unprivileged live-loopback test was skipped. A separately built, capability-enabled loopback probe passed, which shows only UDP loopback capture, not ARP.
- Plan, milestone statuses and the retention policy are in the private GitHub project `arpwatch-ng-tui` (session 1 Done, session 2 In Progress, sessions 3-5 Todo).

### First Real Capture (private)
- A 2.4-day raw ARP capture (504,790 frames, 0 kernel drops) was taken with `tcpdump` and analysed read-only. The prototype decoded every frame. Findings and open questions are recorded privately, outside the repository, because they contain real addresses; do not copy them here.
- Summary without addresses: no IP-to-MAC conflicts; one host generates about 80% of all ARP (a fixed 33-address block polled every 11-18 s, likely a stale printer entry, unconfirmed); one host sweeps the whole /24 every hour (unidentified); one host periodically ARPs for public internet addresses (configuration check pending); the user's own three test sweeps were detectable as one sender querying at least 100 distinct targets in a minute.
- Candidate session 3 highlight rules: talkative host, fixed-range poller, subnet sweep, off-link ARP, IP-to-MAC change, conflicting claims, unsolicited replies.

### Next Work
1. Resolve the open items about the heavy and sweeping hosts (user investigation; the private checklist tracks them).
2. Session 3: offline TUI and configurable highlights using thresholds grounded in the capture.
3. Parked: synthetic regression fixtures with no real addresses.
4. Still unverified: high-traffic, real disk-full and multi-day behavior of the rotating logs; live ARP capture.

### Recovery
- Private chat snapshots and the capture live outside the repository (under `~/sniffit-private/`); never stage or publish them.

## Checkpoint - 2026-12-25 (IPv6 foundation)

- Repository: `/home/sonik/src/sniffit/sniffit-ng`, `main` at `aca791e`, published to `origin/main` as 0.1.8. The pre-existing `.github/copilot-instructions.md` modification, this private checkpoint, and untracked honeypot plans/GeoJSON remain local and uncommitted.
- Added separate bounded IPv6 base-header and Ethernet/SLL link parsers. They expose borrowed payload bytes and up to two VLAN tags; they do not parse extension headers, fragmentation, transport, or jumbograms. The current monitor/capture dispatch and curses UI remain IPv4-only.
- Added synthetic IPv6 header and framing fixtures plus a generated offline pcap exercising valid, truncated, malformed, and EOF outcomes through libpcap and the parser. No live traffic was captured.
- Clang 22 ASan/UBSan and GCC 16 Release: each had 32 tests pass and the live-loopback test skipped for unavailable `CAP_NET_RAW`. GitHub Actions run 51797052160 passed both sanitizer tests and packet-fuzzer smoke for the published commit.
- Next: design bounded extension-header and fragmentation handling, add a family-aware monitor and flow representation, and validate IPv6 end-to-end through generated offline pcap before any curses changes. Keep IPv4 compatibility and resource bounds explicit.
- User requested a stop near 65% of credits consumed; this session has no available credit-usage indicator, so stopped at the verified parser milestone instead.

## Checkpoint - 2026-12-27 (all-flow ASCII view)

- User authorized a broader in-memory ASCII packet view. `all_full_decode = true` requires the existing built-in decode acknowledgment and is disabled by default; the acknowledgment alone does not enable it. Existing Telnet, mDNS and scan switches remain independent.
- Accepted IPv4 flows can display captured packet bytes as hex plus sanitized printable ASCII. The view shares eight globally retained frames, each capped at 65,535 bytes; the new all-flow path skips fragmented or capture-truncated records. It does not decrypt traffic or write packet bytes to disk. Display profiles do not limit retention.
- Added detail-history `PgUp`/`PgDn` and `Home`/`End` navigation. Synthetic offline pcap, monitor, config and PTY tests cover HTTP, encrypted-looking TCP/443 bytes, ICMP, grouped DNS, malformed and truncated packets, EOF, opt-out, ring bounds, size cap and navigation.
- Clang 22 ASan/UBSan and GCC 16 Release: 32 tests passed in each; live-loopback test skipped for unavailable `CAP_NET_RAW`. The PTY test also passed five consecutive sanitizer runs. No live capture was performed.
- Work is local and uncommitted on `main` at `aca791e`; the pre-existing local Copilot instruction change and private honeypot artifacts remain untouched. IPv6 base headers are integrated with monitor, family-aware flow grouping and UI formatting for direct TCP/UDP frames. Packet-local ICMPv6 Echo and NDP Neighbor/Router/Redirect summaries are now available. IPv6 extension headers, fragmentation reassembly, DHCPv6, OSPFv3 and RIPng remain open. `Ctrl-L` full repaint and detail paging have synthetic PTY coverage; whole-screen stale-cell snapshot coverage remains open.

## Checkpoint - 2026-12-28 (Ctrl-L detail repaint)

- The `sniffit-ng` detail pane now handles `Ctrl-L` before the generic dismiss-key helper. It requests a full curses redraw and redraws the selected flow/panel/history without changing monitor state or closing the detail panel.
- Synthetic PTY coverage was strengthened to verify that detail-only text remains present after `Ctrl-L` and that stale detail text is absent. The test passed five consecutive ASan/UBSan runs.
- The Clang 22 package binary was rebuilt from the local source at `/home/sonik/sniffit-private/builds/clang22-package/package/sniffit-ng` on 2026-12-28. Rebuilding cleared file capabilities, but `CAP_NET_RAW` was restored with `setcap cap_net_raw+p ./sniffit-ng`; `getcap` confirms `cap_net_raw=p`. No live capture was run by the agent.

## Checkpoint - 2026-12-28 (IPv6 family-aware flow integration)

- Integrated direct IPv6 base-header TCP/UDP parsing into the monitor and family-aware flow table. Ethernet/SLL and up to two VLAN tags are covered. IPv6 endpoints now sort and render by address family.
- The packet view validates direct TCP/UDP lengths and exposes source/destination ports. Flow grouping canonicalizes reverse IPv6 pairs and keeps IPv4 and IPv6 flows separate.
- Generated offline pcap, parser, flow, monitor and UI-window/PTY tests pass. Clang ASan/UBSan and GCC Release both passed 32 runnable tests; live-loopback remained skipped for the test harness permissions.
- Remaining IPv6 work: Hop-by-Hop/Routing/Fragment/AH/ESP/No-Next-Headers handling, fragmentation reassembly, ICMPv6/Neighbor Discovery, DHCPv6 and OSPFv3/RIPng. No IPv6 live capture was run by the agent.

## Checkpoint - 2026-12-28 (ICMPv6/NDP warning cleanup)

- Packet-local ICMPv6 Echo/NDP summaries and fixed-capacity IPv6 flow decode-history entries are implemented. ICMPv6 and NDP text is bounded to the 256-byte decode record; ordinary IPv4 decode-history behavior remains unchanged.
- Replaced potential truncation-formatting in `src/flow.c` with explicit bounded prefix-plus-summary copies. The copy guarantees NUL termination and does not emit decoder text beyond the fixed record size.
- Clang 22 ASan/UBSan and GCC 16 Release rebuilt successfully after the cleanup. Both complete suites passed 32 runnable tests and skipped one live-loopback test: 33 CTest entries, 32 passed, 1 skipped. No live IPv6 or unrelated-network traffic was captured.
- Remaining IPv6 work is unchanged: extension-header traversal/classification, fragmentation reassembly, DHCPv6, OSPFv3 and RIPng. NDP stateful analysis remains outside the packet-local summaries.

## Checkpoint - 2026-12-28 (IPv6 extension-header traversal)

- Added bounded Ethernet/SLL IPv6 chain traversal for Hop-by-Hop (0), Routing (43), Fragment (44), AH (51), ESP (50) and No-Next-Header (59) classification. The public packet view now retains the base and terminal next-header values, extension count, and first-fragment metadata: fragment offset in bytes, more-fragments, and identification.
- Direct TCP/UDP/ICMPv6 parsing resumes only at the terminal post-extension payload for an unfragmented packet or first fragment. Nonzero fragment offsets do not attempt transport parsing or reassembly. ESP payload is terminal/opaque; No-Next-Header exposes no payload.
- Added parser fixtures for valid Hop-by-Hop→UDP, AH→UDP, Fragment offset/more-fragments, ESP, No-Next-Header, malformed Hop-by-Hop/AH and truncated payload boundaries. Focused parser and flow/monitor tests pass.
- Clang 22 ASan/UBSan and GCC 16 Release rebuilt successfully. Both complete suites passed 32 runnable tests and skipped one live-loopback test: 33 CTest entries, 32 passed, 1 skipped. No live IPv6 or unrelated-network traffic was captured.
- Remaining IPv6 work: extension-chain limits/fuzz coverage, fragmentation reassembly, DHCPv6, OSPFv3 and RIPng. Live IPv6 capture remains unverified.

## Checkpoint - 2026-12-28 (IPv6 bounded fragmentation reassembly)

- Added a standalone fixed-capacity IPv6 reassembly table owned by the monitor. Bounds are 16 datagrams, 64 fragments per datagram, 65,535 reassembled payload bytes, and a 30-second packet-timestamp timeout.
- Reassembly keys source, destination and Fragment identification. It rejects conflicting terminal next headers, conflicting/overlapping data, oversized payloads and excess fragments; duplicate identical fragments can complete an already-ready datagram.
- The monitor emits no flow event for incomplete fragments. When coverage is complete, it dispatches the reassembled terminal TCP/UDP/ICMPv6 payload through the existing flow and decode path. ESP and unsupported terminal protocols remain bounded and opaque.
- Synthetic unit and monitor fixtures cover out-of-order completion, duplicate delivery, conflicting overlap, timeout/slot reuse, and deferred flow events. No IPv6 live capture or unrelated-network traffic was used.
- Clang 22 ASan/UBSan and GCC 16 Release rebuilt successfully after integration. Both complete suites passed 33 runnable tests and skipped one live-loopback test: 34 CTest entries, 33 passed, 1 skipped.
- Remaining IPv6 work: jumbograms, broad extension-chain fuzz coverage, DHCPv6, OSPFv3 and RIPng. Live IPv6 capture remains unverified.

## Checkpoint - 2026-12-28 (DHCPv6 packet-local decoding)

- Replaced the DHCPv6 placeholder with a bounded packet-local decoder. It reports client/server message names and transaction IDs, relay-forward/relay-reply hop and relay-option counts, and bounded top-level option counts. Relay peer/link address bytes and option values are not displayed.
- Added UDP/546 and UDP/547 dispatch and IPv6 flow decode-history summaries. The decoder rejects short messages, relay messages shorter than 34 bytes, oversized options and trailing bytes.
- Added valid Solicitate and Relay-Forward fixtures plus truncated, malformed-relay and malformed-option fixtures. Decoder and IPv6 flow-history focused tests pass.
- Clang 22 ASan/UBSan and GCC 16 Release rebuilt successfully after integration. Both complete suites passed 33 runnable tests and skipped one live-loopback test: 34 CTest entries, 33 passed, 1 skipped.
- Remaining IPv6 work: DHCPv6 relay-depth/option-detail policy, OSPFv3, RIPng, broad extension-chain fuzz coverage and live IPv6 capture. The implementation is packet-local and does not reassemble DHCPv6 application streams across UDP or TCP framing.

## Checkpoint - 2026-12-28 (OSPFv3 fixed-header decoding)

- Replaced the OSPFv3 placeholder with bounded fixed-header decoding for IPv6 next-header 89. It validates version 3, packet type and declared 16-byte-or-longer packet length, then summarizes type, length, router ID, area ID, instance ID and checksum.
- Added direct IPv6 flow decode-history dispatch. It does not infer routes or parse OSPFv3 Hello neighbors, Database Description fields, Link-State Requests, LSAs or authentication details.
- Added valid fixed-header and malformed type/length/truncated fixtures plus an IPv6 flow-history fixture. Clang ASan/UBSan and GCC 16 Release focused and complete suites pass.
- Clang 22 ASan/UBSan and GCC 16 Release both passed 33 runnable tests and skipped one live-loopback test: 34 CTest entries, 33 passed, 1 skipped.
- Remaining IPv6 work: OSPFv3 neighbor/LSA detail, RIPng, DHCPv6 relay/detail policy, broad extension-chain fuzz coverage and live IPv6 capture.

## Checkpoint - 2026-12-28 (RIPng packet-local decoding)

- Replaced the RIPng placeholder with bounded UDP/521 decoding. It validates command, version 1, 4-byte header plus exact 20-byte route-entry framing, prefix length <=128 and metric <=16, then reports command, version and route-entry count.
- Added IPv6 flow decode-history dispatch and synthetic valid, malformed command/version/prefix and truncated-length fixtures. Prefix addresses, route tags, next-hop values and metric values are not displayed or used for routing decisions.
- Clang ASan/UBSan focused and complete suites pass. GCC 16 Release produced no RIPng warning after removing a redundant uint8_t range comparison.
- Remaining IPv6 work: OSPFv3 neighbor/LSA detail, DHCPv6 relay/detail policy, broad extension-chain fuzz coverage, jumbograms and live IPv6 capture.

## Checkpoint - 2026-12-28 (IPv6 jumbogram classification)

- Added explicit `jumbogram` and 32-bit `jumbo_payload_length` fields to the IPv6 packet view.
- Payload length zero now requires a valid Hop-by-Hop Jumbo Payload option for jumbogram classification. The option must be exactly 4 bytes and declare a length greater than 65,535 bytes.
- Valid jumbograms are retained as metadata and return `SN_PACKET_UNSUPPORTED`; no jumbo transport payload is borrowed or parsed. Malformed option lengths, non-Jumbo values, missing options and truncated Hop-by-Hop headers return malformed/truncated results.
- Ordinary IPv6 No-Next-Header zero-payload packets remain accepted with zero transport/payload length.
- Added parser fixtures and ran both complete suites: Clang ASan/UBSan and GCC 16 Release passed 33 runnable tests and skipped one live-loopback test.
- Remaining IPv6 work: OSPFv3 neighbor/LSA detail, DHCPv6 relay/detail policy, broad extension-chain fuzz coverage and live IPv6 capture.

## Checkpoint - 2026-12-28 (narrow-terminal fallback)

- Replaced the below-80x18 size warning with a compact 40-column-style flow view. It shows protocol, abbreviated endpoints, packet totals and text controls while retaining `P`, `L` and `PL` semantic markers.
- Added an actual 40x18 PTY smoke test and a 40-column threshold unit assertion. Full 80x18 and wider PTY behavior remains covered separately.

## Checkpoint - 2026-12-28 (monochrome text-cue verification)

- The text-cue unit test covers no marker, priority `P`, local `L`, and combined `PL` in addition to color pairs. Duplicate compact-test registration was removed.
- The 40x18 PTY test and existing 80x18/wider PTY tests pass under ASan/UBSan and GCC. This validates text behavior, but does not establish live screen-reader or broad low-vision usability.

## Checkpoint - 2026-12-28 (narrow-terminal fallback implementation)

- Replaced the below-80x18 hard size warning with a bounded compact flow view. It shows protocol, abbreviated endpoints, packet totals and text controls while retaining P/L/PL semantic markers.
- The compact path clamps scroll state, uses a 40-column-style layout and keeps j/k, Enter and q controls available. It does not add a new detail-rendering mode for narrower panes.
- Actual 40x18 PTY smoke coverage and existing 80x18/wide PTY coverage pass under Clang ASan/UBSan and GCC 16. Live low-width terminal confirmation remains separate from synthetic PTY evidence.

## Checkpoint - 2026-12-28 (passive SSH identification metadata)

- Added packet-local simplified SSH/TCP22 identification-banner parsing. It recognizes one printable `SSH-<major>.<minor>-<software>` line within 255 bytes, accepts bounded pre-banner text, and returns no banner for short, binary or malformed lines. The parser is standalone; TCP stream reassembly and live end-to-end SSH banner dispatch are not yet claimed.
- Key-exchange offers, SSH binary packet parsing, banner stream reassembly and encrypted payload interpretation remain outside scope. Raw SSH mode remains header-only and excludes payload bytes.
- Focused protocol/flow tests and both complete Clang ASan/UBSan and GCC 16 suites pass. Live loopback remains separately capability-gated.

## Release 0.1.9 - 2026-12-28

- Incremented the project and package version to 0.1.9.
- Added bounded IPv6 foundation support across framing, direct TCP/UDP, extension classification, fragmentation reassembly, ICMPv6/NDP, DHCPv6, OSPFv3 fixed headers and RIPng metadata.
- Extended the authorized live-loopback CTest probe to check both IPv4 and IPv6 UDP observations. The live gate skips without `CAP_NET_RAW`; no live IPv6 capture was successfully verified in this session.
- Publication does not claim live IPv6 readiness, jumbogram payload assembly or OSPFv3/RIPng stateful analysis.

## Release gate closed - 2026-12-28

- The capability-enabled GCC loopback CTest observed both generated IPv4 and IPv6 UDP probes on `lo`; `capture_live_loopback` passed 0.11 seconds.
- The full GCC suite passed 34/34 with the temporary `CAP_NET_RAW` test capability. The Clang suite passed 33 runnable tests with the live test skipped because its sanitizer runtime cannot use file capabilities.
- The offline IPv6 capture pipeline now covers direct UDP and out-of-order Fragment completion through libpcap, monitor, reassembly and flow state.
- Live network IPv6 traffic beyond authorized loopback, jumbogram payload assembly and OSPFv3/RIPng stateful analysis remain open.

## Live HTTPS session alignment - 2026-12-28

- The `ppp0` live TUI was observed with TCP/443 rows aligned by endpoint pair; repeated ephemeral client ports no longer appear as disconnected sessions for the same remote IP and HTTPS service port.
- The implementation remains packet-level aggregation: a flow may include repeated connections and reverse traffic, and it does not prove any individual TCP 4-tuple remains established.
- Unit regressions cover repeated IPv4 and IPv6 ephemeral ports. Live alignment was visually confirmed on `ppp0`, not as a packet-stream/TCP reassembly claim.

## Post-0.2.0 backlog progress - 2026-12-28

- Expanded the libFuzzer packet target to structured and raw IPv4/IPv6 Ethernet and Linux-SLL frames. A 20,000-run ASan/UBSan smoke pass completed with 521 coverage counters and no crash; corpus-backed/fault minimization remains open.
- Added and passed bounded non-IP Ethernet classification for LLDP, STP, RSTP, LACP and CDP plus VLAN/truncated fixtures. This is protocol classification only; LLDP/STP/LACP TLV/BDPU decoders and active monitor flow integration remain open.
- Added text-accessibility markers `P`, `L` and `PL` to the flow table complementing priority/local colors. Existing continuous detail refresh and PTY coverage remain passing.
- SSH/TCP22 already has bounded identification-banner metadata and header-only raw metadata and payload exclusion in protocol, monitor, pipeline and PTY tests; plaintext banner/key-exchange metadata parsing remains a separate implementation.
- CPack 0.2.2 artifacts were generated. ELF NEEDED is `libpcap.so.1`; DEB metadata accepts `libpcap0.8 | libpcap0.8t64`, RPM requires `libpcap.so.1`, and all six executables passed `--help`. Clean disposable-system install/remove checks passed in Debian 12 and Fedora latest containers. The RPM was unsigned, so its disposable QA used `--nodigest --nosignature`; a clean distro matrix remains open.
- The 0.2.3 Fedora-built binary reproduced a Debian 12 SONAME mismatch: ELF NEEDED is `libpcap.so.1`, while Debian 12 exposes `libpcap.so.0.8` to the loader cache. No compatibility symlink or metadata-only workaround was added. Build Debian packages target-native and let CPack derive matching dependencies; a signed RPM and broader Debian/RPM distro matrix remain open.
- A 0.2.3 Debian 12 target-native build now links ELF NEEDED `libpcap.so.0.8`, generates CPack-derived versioned libpcap dependencies, and passes install, `sniffit-ng --version`, executable/config presence and package removal in a clean Debian container. This closes the Debian SONAME branch; RPM signing and wider distro matrix remain open.
- The 0.2.3 unsigned RPM passed install, `sniffit-ng --version`, executable/config presence and removal in Fedora latest using `--nodigest --nosignature`. The RPM package stays unsigned until release-key tooling and a signing key are available; broader Fedora/Debian/RPM matrix coverage remains open.
- The user-run `scripts/sign-rpm-package.sh` CLI supports `--check-only`, `--verify-only`, `--package`, `--key` and confirmation prompts. It fails closed on missing rpm/rpmsign/gpg/key inputs and never creates or imports signing keys.: `SNIFFIT_NG_RPM_SIGNING_KEY` is exposed as a CMake cache string and `scripts/sign-rpm-package.sh` refuses missing package/key/rpmsign/secret-key inputs. Default builds remain unsigned; actual signing is not claimed without a configured release key.
- LLDP remains a placeholder decoder. A recent implementation attempt was reverted after TLV fixture mismatch; no LLDP chassis, port or TTL claim is made from live or synthetic traffic.
- GitHub Actions now has an unsigned CPack package smoke job that builds tests-disabled RPM/DEB artifacts and verifies at least one `.rpm` and one `.deb`. The workflow does not add signing credentials or publish packages.

## Checkpoint - 2026-12-28 (inbound SSH banner metadata)

- Fixed the SSH raw/header detail path so inbound TCP/22 identification banners are retained as bounded sanitized ASCII metadata. The banner is displayed in the detail pane without storing or hex-dumping SSH payload bytes.
- Synthetic outbound and inbound monitor coverage verifies that the raw SSH record keeps headers only and carries `SSH-2.0-*` identification text independently. A bounded 255-byte per-flow banner prefix now joins split server payload fragments, and packet-local KEXINIT offers summarize KEX/host-key name lists without payload retention. Full Clang ASan/UBSan suite passed 33 runnable tests with the live-loopback test skipped.

## Checkpoint - 2026-12-29 (CDP/LACP fixed-header decoding)

- Replaced CDP and LACP placeholders with bounded fixed-header/TLV summaries.
- CDP validates its LLC/SNAP header, fixed version/TTL/checksum, and bounded TLV framing; it reports version, TTL and TLV count.
- LACP validates subtype/version, Actor/Partner/Collector/Terminator TLVs and bounded zero reserved/padding bytes; it reports Actor/Partner keys and state octets.
- Valid and malformed/truncated fixtures pass; topology/neighbor-state tables and monitor flow integration remain open.

## Checkpoint - 2026-12-28 (LLDP TLV summary decoding)

- Replaced the LLDP placeholder with a bounded mandatory-TLV summary decoder. It validates the End of LLDPDU TLV and chassis/port/TTL TLV framing, then reports TLV count, chassis subtype, port subtype and TTL in seconds.
- The implementation does not display or retain chassis/port identifier values and does not maintain neighbor state. Synthetic fixtures cover valid TLVs plus short frames, truncated TLV lengths, missing End TLVs and malformed TTL lengths.
- A fresh Clang 22 ASan/UBSan private build passed 33 runnable tests and skipped one live-loopback test: 34 CTest entries, 33 passed, 1 skipped.

## Checkpoint - 2026-12-29 (ICMP width, refresh/ranking and focus filters)

- ICMP payload rows now select 12/8/4/2 bytes from detail-pane width, preserving offsets and printable ASCII fallback.
- Continuous detail refresh uses priority-first, recent-session-second and ordinary-byte/endpoint ranking with a one-second coalescing interval.
- Source/destination host/port filters and selected-flow `f`/`F` focus controls are implemented with unit and PTY coverage.
- Terminal text cues and compact 40x18 layout remain covered synthetically. Live low-color, monochrome and screen-reader confirmation remains open; no accessibility claim is made for assistive-terminal behavior not exercised interactively.

## Checkpoint - 2026-12-29 (SSH split banner and KEXINIT metadata)

- Added an 255-byte 30-second per-flow SSH banner prefix assembler for consecutive server payload fragments.
- Added bounded packet-local SSH KEXINIT parsing for KEX and host-key name-list summaries.
- Raw SSH/header storage remains bounded and does not retain payload bytes. General TCP stream reassembly and encrypted payload interpretation remain open.

## External address lookup verification - 2026-12-29

- The opt-in HTTPS lookup against ifconfig.io returned 184.147.60.161.
- A deterministic unreachable-local-proxy failure test verified false return and cleared external address state. No provider contact is used in failure coverage.

## Checkpoint - 2026-12-29 (IS-IS/HSRP/GLBP fixed-header decoding)

- Added Ethernet LLC classification for IS-IS plus bounded fixed common-header/PDU-type summaries.
- Added HSRPv1 UDP/1985 summary fields for opcode, state, priority, group and virtual IP, and GLBP UDP/3222 fixed version/type/group/priority/state fields.
- These implementations remain packet-local; they do not maintain adjacency, active/standby, virtual-forwarder or routing state.

## Checkpoint - 2026-12-29 (RIP v1/v2 packet-local decoding)

- Replaced the RIP placeholder with bounded UDP/520 v1/v2 fixed-header and exact 20-byte route-entry framing validation.
- It reports command, version and route-entry count; prefixes, next-hop values, metrics and route state remain unimplemented.
- Valid, malformed command/version/reserved-field and truncated-length fixtures pass. IS-IS, HSRP and GLBP remain open pending verified framing fixtures.

## Package QA - 2026-12-29 (RPM signing tool)

- `scripts/sign-rpm-package.sh --check-only` and `--help` pass on the helper CLI.
- The local environment lacks `rpmsign` and no secret GPG key is available, so signing was not attempted.

## Package QA - 2026-12-29 (target-native distro matrix)

- `scripts/test-package-matrix.sh --all` builds disposable target-native Debian 12 and Fedora latest artifacts under `~/sniffit-private/package-matrix/`.
- Debian 12: six executables passed install/--help/removal; ELF NEEDED is `libpcap.so.0.8` and highest observed GLIBC symbol is `GLIBC_2.34`.
- Fedora latest: six executables passed install/--help/removal; ELF NEEDED is `libpcap.so.1`.

## Live-loopback gate - 2026-12-30

- The non-sanitized `test_capture_live` binary has `cap_net_raw=p`.
- CTest `capture_live_loopback` passed in 0.11 seconds and observed both self-generated IPv4 and IPv6 UDP probes on `lo`.
- This capability pass is separate from ASan/UBSan suites; sanitizer binaries remain without file capabilities.

## Package QA - 2026-12-29 (libpcap compatibility)

- Target-native Debian 12 clean-container builds are supported by `scripts/test-package-matrix.sh --debian12`. The generated DEB uses `libpcap.so.0.8` and has a highest observed GLIBC requirement of 2.34.
- Debian and Fedora target-native rebuild work is required before cross-distro package readiness can be claimed.


- Target-native Debian 12 package payload ELF NEEDED is `libpcap.so.0.8`; package metadata accepts `libpcap0.8 | libpcap0.8t64`.
- A clean Debian 12 package run verified package dependency resolution; direct package extraction also verified the SONAME.
- A clean Fedora latest container installed the unsigned 0.2.5 RPM, ran `--help` for all six executables and removed the package successfully. RPM QA used `--nodigest --nosignature`.

## License status - 2026-12-29

- The successor repository is licensed under Apache-2.0, with copyright 2026 Sonik Bhoom. `LICENSE`, README, CMake and CPack metadata agree. Legacy source and third-party components remain separately licensed.
## Checkpoint - 2026-12-29 (0.2.6 protocol expansion)

- OSPFv3 Hello fixed fields and DHCPv6 relay-depth policy are implemented.
- LLDP/CDP sanitized identifiers, MPLS/IP-in-IP/VXLAN/Geneve fixed headers, BGP UPDATE section counts and OSPF LSA fixed counts are implemented.
- STP/RSTP, LACP, RIP/IS-IS/HSRP/GLBP state tables are bounded and packet-timestamp expired.
- Target-native Debian 12 and Fedora latest package matrix scripts pass their six-executable smoke checks.
- Live topology, route inference, inner-tunnel dispatch and TCP stream reassembly remain separate open evidence/implementation gaps.
- Full suite: 36 runnable tests pass and live loopback remains skipped when capability is unavailable.

## Checkpoint - 2026-12-29 (BGP UPDATE and OSPF LSA fixed sections)

- BGP UPDATE packets now report strict withdrawn/NLRI section lengths and bounded section counts; AS-path and prefix NLRI decoding remain open.
- OSPFv2 and OSPFv3 Link-State Update packets report bounded advertised/LSA header counts; LSA body parsing and route inference remain open.
- Full suite passes under Clang ASan/UBSan; live routing traffic remains unverified.

## Scope Decision - 2026-12-29 (TCP reassembly)

- General TCP stream reassembly is out of scope until a concrete authorized protocol need is documented.
- The existing implementation remains packet-local, so split HTTP start lines, Telnet negotiations and BGP/SSH binary messages may be missed or incomplete.
- SSH banner assembly is a bounded 255-byte, per-flow prefix exception only; it is not generic TCP reassembly or encrypted payload recovery.
- If revisited, acceptance criteria must define 4-tuple/sequence ownership, retransmit/overlap handling, timeout/slot limits, memory caps, EOF/reset behavior and adversarial fixtures.

## Checkpoint - 2026-12-29 (OSPFv3 Hello and DHCPv6 relay policy)

- OSPFv3 Hello decoding now validates the 36-byte fixed/neighbor boundary and reports interface ID, priority, intervals, DR/BDR and bounded neighbor count. Neighbor IDs and LSA parsing remain open.
- DHCPv6 relay messages now report relay depth and reject relay hops at or above the four-hop bound. Relay peer/link address values remain hidden.
- Live IPv6 traffic beyond authorized loopback remains unverified.

## Checkpoint - 2026-12-29 (LLDP/CDP identifier values)

- LLDP mandatory TLVs now include sanitized interface-name/port-name and MAC chassis text when subtypes are known.
- CDP TLV parsing can surface bounded Device-ID, Software-Version and Platform text values while rejecting non-printable identifiers.
- Address, neighbor-topology and live hold-time state remain separate evidence gaps; no identity is treated as authenticated.

## Checkpoint - 2026-12-29 (bounded routing and redundancy state)

- Added fixed-capacity STP/RSTP topology observations with root bridge election and 30-second expiry.
- Added LACP Actor/Partner state observations with 64-entry capacity and 30-second expiry.
- Added RIP route, IS-IS adjacency, HSRP group and GLBP forwarder state tables with bounded capacity and packet-timestamp expiry.
- Standalone and monitor fixtures pass under Clang ASan/UBSan. This is observation state, not proof of election correctness, route validity or live link/topology truth.
- Full suite: 36 runnable tests pass and live loopback remains skipped.
## Checkpoint - 2026-12-28 (STP/RSTP fixed-header decoding)

- Added bounded STP/RSTP fixed-header summaries for protocol ID, version, BPDU type, flags, root/bridge priority and identifier fields, root cost and port ID. Proposal/agreement flags are identified for RSTP.
- The implementation is packet-local and does not maintain topology, election state, root-port state or link-state transitions. The non-IP Ethernet parser already identifies STP/RSTP classification; active monitor flow integration remains open.
- Valid STP/RSTP and malformed protocol/type/length fixtures pass with Clang ASan/UBSan and GCC 16. Both complete suites pass 33 runnable tests with the live loopback test skipped.
