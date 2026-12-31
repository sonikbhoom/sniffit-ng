# Sniffit NG Development Plan

## Goal

Build a separate, defensive C successor to Sniffit that preserves its useful curses workflow while removing the legacy memory-safety, privilege, and reliability problems. Evolve it into a family of service-focused tools backed by shared capture, parsing, flow, policy, and UI components, so home users and network professionals can select the view that fits their task without duplicating core code. Verified long-running stability is a core product goal alongside safe packet handling and a clear, usable curses interface; do not claim readiness without measured soak evidence. Keep successor work in the independent nested repository `/home/user/src/sniffit/sniffit-ng`; the legacy application remains under `/home/user/src/sniffit/sniffit-legacy`.

## Evidence Driving the Work

The source review found packet parsing that does not receive or check libpcap's captured length, packet-declared lengths copied into fixed 5,000-byte plugin buffers, and an uninitialized description passed to `strcpy` in basic `-i` mode. Other high-risk paths include unchecked curses/config input, unsafe DNS compression parsing, unbounded ICMP code table indexing, root-owned logging/helper behavior, signal handlers that call curses, and a connection-list teardown leak. The prior checksum byte-order correction is a narrow legacy fix; it is not the successor's parser design.

## Design Principles

- Use C17 and small modules with explicit ownership and narrow interfaces: capture, packet parsing, filtering/configuration, flow state, output/logging, and curses UI.
- Pass every parser a byte pointer and captured length. Use checked offsets and lengths; never use packet declarations as proof that bytes are captured.
- Parse bytes without unaligned structure casts. Represent packet fields in host order or byte arrays with documented conversions.
- Keep the UI on one event loop. Deliver capture events through a bounded queue; do not call curses from signal handlers or share mutable UI state across processes.
- Treat long-running stability as a primary design pillar: bound retained state and resource use, keep monitoring lightweight, and verify the exact baseline build over sustained operation before making stability claims. Keep experimental builds separate from a running soak baseline.
- Keep policy independent of low-level capture and terminal details. In C, use small structs and function interfaces where they provide real boundaries; avoid a pattern or abstraction quota.
- Leave the legacy source intact and use offline fixtures/local test traffic for development.

## Service-Oriented Toolset Objective

Move from one general-purpose executable toward focused service entry points that share the existing `sniffit-ng` libraries and safety controls. A focused binary is a profile over shared components, not a copied parser or a separately improvised capture implementation. Users may still use the general monitor when they need cross-protocol context.

`arpwatch-ng-tui` is a deliberate companion tool, not a pending service profile or integration gap. It remains a low-level, receive-only observer for seeing which IPv4 peers are exchanging ARP claims and requests in real time or in a saved capture. Keep its bounded ARP analysis, host view, and logging focused on that link-layer job.

```mermaid
flowchart TD
	Operator["Home user or network professional"] --> Tools

	subgraph Tools["IPv4-focused entry points, shared implementation"]
		General["sniffit-ng<br/>general flow monitor"]
		DNS["sniffit-dns<br/>DNS, mDNS, DNS-SD"]
		LAN["sniffit-lan<br/>IPv4 LAN services"]
		Routing["sniffit-routing<br/>IGMP, OSPF, BGP, GRE"]
	end

	Tools --> Core

	ARP["arpwatch-ng-tui<br/>ARP replay and live monitor"] --> ARPCore

	subgraph ARPCore["ARP observer backend, reusing capture primitives"]
		ARPReplay["Offline pcap or authorized live capture"] --> ARPState["Bounded ARP parser, analysis, and logging"] --> ARPUI["ARP TUI and host summaries"]
	end

	subgraph Core["Shared sniffit core"]
		Capture["Authorized live capture or offline pcap"]
		Parse["Bounded link, IP, TCP, UDP parsing"]
		Select["Capture/display filters and service dispatch"]
		Decode["Built-in protocol decoders"]
		Policy["Field display, payload consent, retention policy"]
		Output["TUI, concise text, structured output"]
		Capture --> Parse --> Select --> Decode --> Policy --> Output
	end

	subgraph DecodeModes["Decoder scope"]
		Clear["Visible unencrypted fields<br/>bounded structured summaries"]
		Metadata["TLS/HTTPS and SSH<br/>visible handshake metadata only"]
		NoDecrypt["Encrypted content remains opaque"]
		Raw["Full payload/packet bytes<br/>separate explicit opt-in"]
	end

	Decode --> Clear
	Decode --> Metadata
	Decode --> Raw
	Metadata --> NoDecrypt
```

### Migration Roadmap

1. **Finish and characterize current summaries.** Keep the general monitor working while adding useful bounded summaries to supported protocol paths. Test valid, truncated, malformed, and unrecognized records from generated pcaps. Do not equate a port label with confirmed protocol identification.
2. **Make disclosure policy explicit per data class.** Structured protocol fields should be available by default on authorized captures when they are bounded and useful. Keep full payload/packet hex, persistent payload logging, and collection of credentials or private content off by default and separately authorized. For mDNS/DNS-SD specifically, review the captured stable identifiers and TXT values; define a documented allowlist/redaction policy so useful service, model, and endpoint information can be retained without casually displaying every identifier.
3. **Extract reusable service profiles.** Initial CMake frontends now build as `sniffit-dns`, `sniffit-lan`, and `sniffit-routing` over the same IPv4 capture/parser/flow/UI libraries. The DNS profile includes DNS over TCP/UDP and mDNS/DNS-SD over UDP/5353. Their profiles filter the displayed flows; they do not narrow capture or accounting. Current IPv6 mDNS is therefore not visible yet. `sniffit-lan` covers supported IPv4 LAN flows; ARP remains the separate low-level observer described above, not a feature this profile is expected to absorb. Next verify profile selection through each executable and installed package; then decide whether additional configuration/output differences justify profile-specific defaults.
4. **Add protocol families by prerequisites.** Extend the current Ethernet/IPv4 path first. Add IPv6 parsing before DHCPv6/OSPFv3, and non-IP Ethernet dispatch before LACP/MPLS. Add bounded TCP reassembly only when a concrete packet-split protocol need justifies its memory, timeout, and test complexity.
5. **Keep encrypted protocols useful without decryption.** Add only packet-visible SSH and TLS/HTTPS metadata such as banners, negotiation/version fields, and supported handshake metadata. Do not decrypt, recover secrets, or infer protected application content.
6. **Package profiles as a coherent product.** Install a general tool plus focused entry points from one shared build, with per-profile defaults and optional common config. Verify packages and `--help` on clean target distributions; avoid maintaining duplicate binaries that drift in parser, privilege, or privacy behavior.

### Service-Tool Acceptance Criteria

- Every focused executable is a thin profile over shared capture/parser/flow libraries; no protocol parser is copied between binaries.
- Selecting a profile limits displayed/decoded traffic but does not silently alter unrelated capture behavior. The user can choose authorized live capture or offline fixtures.
- Built-in structured summaries are bounded, sanitized, and tested. TLS/SSH payloads remain encrypted and opaque; no active probing or packet generation is added.
- Raw packet bytes and payload logging remain distinct opt-ins with visible warnings, explicit acknowledgments, bounded retention, and tests for clearing/disabling behavior.
- The general app and each focused profile produce equivalent decoder output for the same synthetic pcaps. CI builds all profiles and exercises decoder, configuration, privilege, and PTY behavior.
- Service-name lookups are labels from configured/system databases, not proof that the traffic is the named protocol.

## Delivery Stages

1. **Characterize parity:** Record legacy options, config behavior, interface layout/key bindings, live/offline capture, filters, connection counters/details, logging, plugins, and packet generation as a legacy behavior that is out of scope for the successor. Mark unsafe or incompatible behavior explicitly.
2. **Bootstrap `sniffit-ng`:** Maintain a standalone build, tests, and documentation. Start with a pure-C parser library so its safety can be tested without privileges, libpcap, or curses.
3. **Safe packet model:** Parse supported link framing and IPv4/TCP/UDP/ICMP using captured-span checks. Validate version, IHL, total length, and transport lengths. Expose payload only as a bounded view. Compute checksum validity without rejecting captures solely because of NIC checksum offload.
4. **Capture and flow engine:** Add live and offline libpcap sources, selected-interface/link-type validation, explicit filters, bounded flow state, and a bounded event queue. Do not require the whole application to remain root; open capture resources with the least required privilege, then drop privileges.
5. **Curses parity:** Recreate the connection list, selection/details, masks, packet-rate panel, and familiar key navigation. The UI consumes model events and never parses packets or owns capture handles.
6. **Output, config, extensions:** Add a validated config parser, restrictive file creation, bounded protocol decoders, and regression fixtures. Built-in bounded decoders are the default. Optional researcher decoders are statically linked at build time, selected by per-module runtime config, and require the explicit `tainted_extensions = true` opt-in for every protocol. They run as native in-process code and are not sandboxed; isolation remains a separate future decision if a concrete need arises.
7. **Hardening and release:** Run compiler warnings/static analysis, ASan/UBSan, parser fuzzing, offline replay tests, and pseudo-terminal UI tests. Document platform support, permissions, threat model, migration limits, and any parity gaps.

## Inspection Gates

Before starting a stage, state its bounded deliverable, prerequisites, and a pass/fail check. If a required dependency, permission, or test fixture is unavailable, mark the stage blocked or partially verified rather than claiming completion.

After each stage, inspect the changed interfaces and tests against the stage's acceptance criteria. Run the narrowest test first, then the full sanitizer suite when relevant. Record failures and repair them before starting another feature slice.

**Capture gate before further curses work:** A generated offline pcap must traverse libpcap, the bounded parser, and flow state; tests must assert valid, truncated, malformed, and end-of-file outcomes using both `caplen` and wire length. A local live-capture probe may generate only its own loopback UDP packet. If opening loopback capture is denied, mark that test skipped with the exact permission reason; do not switch to third-party traffic or silently weaken the check. No further curses implementation proceeds until the offline end-to-end gate passes and the loopback result is recorded.

At each inspection checkpoint, report: deliverable completed, exact command/test result, environmental limitations, and the next achievable stage. Keep live capture, privilege separation, and UI changes as separate reviewable slices.

## Current Inspection Record

- **Offline capture pipeline:** Passed with ASan/UBSan. The generated pcap traversed libpcap, the bounded parser, and flow state; valid, truncated (`caplen < wire length`), malformed, and EOF outcomes were asserted.
- **Live loopback capture:** The post-drop test now waits on libpcap's selectable fd and uses the permitted-only `CAP_NET_RAW` path. A non-sanitized probe with temporary `cap_net_raw+p` passed after opening pcap, dropping capabilities, and capturing its own loopback UDP packet. The regular ASan/UBSan run skips live pcap because the test runner lacks `CAP_NET_RAW`.
- **Linux cooked capture and live NTP:** The user confirmed live capture on `ppp0` (libpcap DLT_LINUX_SLL). `ntpdate -4 -q time.nrc.ca` succeeded against `132.246.11.227` at stratum 2; the curses detail pane showed one request/reply pair and decoded NTPv4 client/server metadata, including server precision `-25` and reference ID `84f60be9`.
- **Gate status:** Offline and post-drop loopback capture gates passed. The user confirmed the live curses application now renders successfully with the capability-backed capture path. This closes the initial live UI bring-up gate; remaining parity interactions and longer-running capture behavior stay on the feature checklist.
- **Rate panel:** A deterministic three-second packet/byte sampler is implemented and unit-tested. The user confirmed the live rate display check is complete; the temporary file capability was removed afterward.
- **ICMP Enter details:** A right-side pane preserves the flow list on the left. Echo request/reply type, direction, identifier, sequence, and up to 256-byte hex/ASCII records append to a scrolling history as packets arrive; up to 16 records/flow are retained in memory, with longer payloads marked truncated and their original size shown. The pane does not repaint on idle polls; navigation keys switch flows, and other keys close it. Config acknowledgment gates all payload retention; no payload is written to disk by this feature.
- **Live inspection updates:** The detail pane now continues to refresh while capture runs, including new flows and updated counters. Selection remains tied to flow identity as sorting changes, and arrow navigation changes the inspected flow. A PTY regression covers these behaviors.
- **Telnet full decode:** `full_decode = true` requires its own exact config acknowledgment, separate from ICMP payload inspection. It retains at most eight TCP/23 frames, capped at 65,535 bytes each, in zeroed-on-clear in-memory storage; the UI prints offset hex only, labels IP addresses as packet claims, and shows Ethernet/SLL local-link metadata. Synthetic capture-pipeline and PTY tests cover retention, ring wrap, flags, displayed bytes, origin caveats, and updates while details are open. This does not establish live-capture readiness or authenticate packet origin.
- **Interface context:** Live mode shows the interface and local IPv4 in the title. External IPv4 lookup is default-off and makes one HTTPS request to ifconfig.io only when explicitly enabled for an RFC 1918 interface. The request has not been manually exercised; no external request is part of tests.
- **Flow colors and priority:** When terminal colors are available, configured `ui_priority` protocol/port matches are always red, including selected rows, and take precedence over the muted-green local-address cue. Non-priority local addresses remain muted green. The default priority set is `22/tcp,23/tcp`; rows sort priority-first, then by total observed bytes descending, then endpoint order. 256-color terminals receive muted palette shades, with basic-color fallback elsewhere.
- **README screenshots:** Redacted monitor and inspection screenshots are linked in the README. Unredacted originals are ignored by Git.
- **Configurable priority flows:** `ui_priority` accepts bounded TCP/UDP port pairs, defaults to `22/tcp,23/tcp`, and may be empty to disable priority highlighting. Matching either endpoint keeps the flow red and in the priority group; each group sorts by total observed bytes and then endpoints.
- **Current test status:** The ASan/UBSan suite passed all 18 runnable tests; its live loopback test remains skipped because the sanitizer binary does not have `CAP_NET_RAW`. The non-sanitized loopback test passed separately after the user granted the capability to `build/live/test_capture_live`. Test targets explicitly keep assertions enabled under `NDEBUG`, preventing fixture setup calls inside assertions from disappearing in optimized builds.

## Architecture Review: 2026-10-11

- **Safety and module boundaries:** The C17 build separates packet parsing, capture, flow state, decoding, configuration, privilege handling, and curses UI. Parsing receives captured lengths; the supported Ethernet/SLL plus IPv4 path validates link, IP, and transport spans. Flow count, per-flow histories, and queued monitor events have fixed limits, and counters saturate. Compiler warnings, ASan/UBSan tests, offline fixtures, and a libFuzzer parser target are available. These controls bound resource use; they do not by themselves establish multi-day reliability.
- **Decoder policy:** Built-in bounded decoders are the default. Optional native HTTP/protocol callbacks are included at build time, selected by runtime per-module mode, and invoked only when `tainted_extensions = true`. This flag is an explicit permission to run trusted in-process code, not a sandbox. Built-in summaries and raw IPv4 metadata do not require the flag. No feature may bypass encryption or access controls.
- **Long-running monitoring:** The flow table is capped at 256 entries and the monitor event queue at 128. Idle-flow expiry is evaluated while processing packets, not by an independent timer; stale entries can remain visible during silence, though the table stays bounded. Multi-day memory, CPU, counter, and idle-flow behavior remains unverified beyond the 2026-11-10 baseline soak result below and is tracked in Functional TODOs.
- **Baseline soak, 2026-10-15:** The current build has run on `enp0s31f6` and `ppp0` since Oct 12. The five-minute root sampler recorded 950 and 953 samples respectively, with zero down rows. RSS stayed essentially flat on `enp0s31f6`; `ppp0` had one transient peak and returned near baseline. Continue the unchanged baseline through Oct 31 before assessing longer-run readiness. This is preliminary evidence, not a general stability guarantee.
- **Baseline soak, 2026-11-10 (more than one week):** One unchanged `clang21-verify` build (an older commit; the exact commit and config were not recorded) has run `--interface ppp0` since 2026-11-01 13:14 local, 8.88 days at the time of review. The five-minute root sampler recorded 2,558 of 2,558 expected samples for the process with no gaps, no restarts, and no down rows during the run (the seven earlier down rows, 11:10-13:10 on Nov 1, predate the process). RSS rose from 39,172 KB to 39,712 KB (+540 KB, +1.4%), almost all in the first 25 minutes; from 13:40 on Nov 1 it grew only 28 KB, in three small steps, and has been flat since 2026-11-03 04:10, with VmHWM equal to RSS. File descriptors stayed at 4 and threads at 1. Per-process CPU averaged 0.077% of one core (peak 1.26% of a sample). Swap stayed at 0; host available memory was 45-57 GB and the peak one-minute load was 2.71. The user reports the app remains responsive and usable in its session window (a manual observation, not instrumented). Limits: one build, one interface and traffic mix, five-minute sampling that can miss short spikes, and no capture of crash or UI logs because none occurred. This supports a claim of more than one week of stable operation for this build and workload only. The user intends to keep the same binary running for the full 30 days (until about 2026-12-01); record the final results then. The next stability test will include all builds.
- **Terminal workflow and accessibility:** The connection list, detail pane, filters, counters/rates, and familiar keyboard navigation are present; colors have a non-color fallback. The current view requires at least 80 columns by 18 rows, and local/priority cues are not all expressed in text. Screen-reader and low-vision usability have not been validated; track them as interface work rather than claiming accessibility completion.

## Initial Feature Policy

- Preserve authorized live monitoring, offline pcap replay, filters, counters, connection summaries/details, and conventional logging.
- Keep payload display user-selected and in-memory by default. Do not automatically identify or extract credentials. Do not bypass encryption or access controls; security advisories and passive metadata summaries are not decryption features.
- Keep the application receive-only: do not add packet generation or active probes. Test harnesses may generate only their own loopback traffic under the existing test restrictions. Reconsider packet generation only after a concrete authorized test-network use case is documented and explicitly approved.
- Treat legacy config/CLI compatibility as a migration aid, not as permission to preserve unsafe parsing or ambiguous semantics.

## Approval Boundary

Payload logging is off by default and will not be enabled by a config file or remembered preference. The run-time `--payload-logging` switch enables persistent payload capture only for that invocation; `--payload-log PATH` selects an alternate output path. When supplied, the program displays an ethics/privacy warning covering authorization, consent, data minimization, secure storage, and retention, then requires the operator to type exactly `I ACKNOWLEDGE THE PRIVACY AND AUTHORIZATION RISKS` on `/dev/tty` before capture starts. Declining or running without a controlling terminal fails closed; there is no silent or unattended acknowledgment bypass. The output file is created exclusively with mode `0600`, and existing files/symlinks are rejected. The UI visibly indicates when payload logging was enabled for the replay. Tests verify the exact acknowledgment, fail-closed behavior, permissions, no-overwrite policy, and hex-only payload encoding.

ICMP Echo payload inspection is a distinct, in-memory-only feature. It is disabled by default and requires either `--inspect-payloads` or `inspect_payloads = true` in config, plus the active built-in decode acknowledgment. This persisted marker avoids repeating a prompt but does not enable payload logging. When enabled, up to 16 recent ICMP Echo records per flow are retained, each with at most 256 payload bytes; larger samples are truncated and their original length is preserved for display. Printable text is sanitized before display. Disabling the setting clears retained sample bytes.

Telnet Full Decode is a separate, default-off feature controlled by `full_decode = true` and the active built-in decode acknowledgment. It retains up to eight parser-accepted TCP/23 frames, with a 65,535-byte per-frame storage cap, in memory only; disabling it, resetting monitor state, or shutting down clears the retained bytes. Malformed or genuinely truncated packets are not associated with flows and therefore are not shown. The detail pane displays hex with a printable ASCII gutter and labels capture truncation/storage limits.

All-Flow Full Decode is a separate, default-off feature controlled by `all_full_decode = true` and the active built-in decode acknowledgment. It retains up to eight accepted frames globally across flows, sharing the existing full-decode ring, with a 65,535-byte per-frame storage cap. It is not persistent and does not write payloads or packets to disk. It skips fragmented, malformed and capture-truncated records. It renders packet bytes as hex and printable ASCII with control/high-bit bytes substituted by dots. It is not TCP stream reassembly or decryption: TLS, SSH and other encrypted traffic remain encrypted, while already-readable bytes may be shown. Hex and IP header source fields describe captured bytes and unauthenticated packet claims, not verified authorship. Ethernet does not encode direction; Linux cooked packet type and source address are local-link observations. Correlate with independent endpoint, firewall, VPN, service-authentication, or upstream records when attribution matters. Never use unrelated third-party traffic as a development fixture.

Packet generation and active probes are out of scope; the application has no packet-transmission path. Test harnesses may generate only their own loopback traffic under the existing test restrictions. No stealth, evasion, or third-party traffic testing is in scope. Reconsider application packet generation only after a concrete authorized test-network use case is documented and explicitly approved.

The user has explicitly authorized development and testing of live capture against self-generated loopback traffic. This authorization does not extend to unrelated hosts or networks; tests must send and inspect only their own localhost probes.

## Acceptance Criteria

- Malformed, truncated, or oversized packets never cause out-of-bounds reads/writes; parser APIs cannot read beyond captured bytes.
- Parser unit tests and fuzz targets cover boundary lengths, bad offsets, VLAN framing, fragments, and transport headers.
- No curses operation runs in an asynchronous signal handler, and capture-to-UI communication is bounded.
- Legacy interaction goals have a documented parity checklist; unsafe behavior is replaced with a deliberate and documented safer equivalent.
- The application remains receive-only and has no packet-generation path; test harnesses generate only their own loopback traffic under the existing test restrictions.
- ICMP payload display defaults off, is bounded to in-memory Echo samples, and requires the recorded config acknowledgment; persistent logging remains separately gated.
- The independent project builds and its non-privileged tests pass without touching the legacy tree.

## Milestone Checkpoint: 2026-10-10

- **Publication choice:** Public repository, no license file for now. Public visibility does not grant reuse rights; revisit licensing before inviting contributions or advertising reuse.
- The isolated `sniffit-ng` project has a safe Ethernet/IPv4 parser, bounded TCP/UDP/ICMP flow state, offline and live libpcap sources, a bounded monitor event queue, an initial curses workflow, and fail-closed acknowledged payload logging.
- The non-sanitized `cap_net_raw+p` loopback test passed after privilege drop. The user confirmed the live curses screen and three-second rate display. The sanitizer suite passes; its live test is intentionally skipped when run without `CAP_NET_RAW`.
- Authorized LAN ping: `lan-host` resolved to `192.0.2.6`; eight ICMP echoes sent via `enp0s31f6` succeeded with 0% loss while the live monitor was running, and the user confirmed the GUI check worked. No broader LAN scan was performed.
- ICMP detail MVP: Enter now shows ICMP Echo request/reply type, identifier, sequence, and sanitized payload text when the config-backed inspection acknowledgment is active. Samples are limited to 256 bytes each and cleared when inspection is disabled.
- Published Git milestone: public repository `sonikbhoom/sniffit-ng`, branch `main`; local work is pushed. The repository currently has no license, by user choice.

## Hardening Checkpoint: 2026-12-31

Done in 0.2.6.1: build mitigations, SLL and IPv6 payload logging, IPv6 CVE-2026-142748 detection, `sudo` privilege drop for offline parsing, a pipeline fuzzer, group-restricted RPM capture permissions, warnings on all targets and `SECURITY.md`.

`scripts/test-package-matrix.sh` did not pass input to its containers, so it reported success without running anything until this date. Treat earlier results from the script as unverified. With the fix, Debian 12 and Fedora latest install checks passed.

Done in 0.2.6.2: the README no longer claims summaries the application does not produce, the DEB sets the same capture permissions as the RPM, the long argument lists in `main.c` are now structures, and `ui.c` is split into the event loop (`ui.c`), flow list (`ui_screen.c`), detail view (`ui_detail.c`) and history rendering (`ui_history.c`).

Open:

- Give IPv6 flows the general security advisories and include IPv6 in the priority-port log. CVE-2026-142748 detection covers both IP versions.
- Connect the ARP, CDP, Geneve, IP-in-IP, IS-IS, LACP, LLDP, MPLS, RSTP, STP and VXLAN decoders to the application.
- Show the STP, LACP, IS-IS, RIP, HSRP and GLBP state that the monitor tracks.
- Test the privilege drop under `sudo` and payload logging on a live PPP link.
- Report or count fragments that payload logging omits.
- Improve BGP, OSPF and SSH fuzz coverage.

## Project TODO Checklist

This is the canonical list of open project work. Add newly agreed TODOs here under the matching category; remove or check off items when they are completed. Detailed decoder notes and constraints follow the checklist.

### Functional

| Status | Task |
| --- | --- |
| [x] | Fix sanitizer crashes in `capture_offline` and `capture_pipeline` caused by `NDEBUG` compiling out pcap fixture setup inside assertions; keep assertions enabled for test targets and rerun the complete sanitizer suite. |
| [x] | Manually verify the opt-in external-address lookup and its failure path on an authorized live interface. Provider success was verified against ifconfig.io and returned 203.0.113.161; an unreachable-local-proxy failure test verified false return and cleared external address state. No third-party provider is contacted by failure coverage. |
| [ ] | Restart and complete a multi-day baseline soak. The planned soak failed when the terminal application crashed; its old data was removed, so coverage and failure details cannot be recovered and it provides no stability evidence. **In progress (2026-11-10):** a replacement soak has run 8.9 days without a restart (see "Baseline soak, 2026-11-10"); the user will continue the same unchanged binary for the full 30 days (until about 2026-12-01), so keep this item open until that run's final results are recorded. The next stability test should cover all builds. Record the exact build/config, sample coverage and down rows, process restarts, RSS/VmHWM trends and peaks, per-process CPU, host load, available memory/swap, and crash/UI logs. Keep the running binary and config unchanged during the run; build and test new features separately. Use the new evidence to decide whether to extend the soak or claim only the tested duration and workload; this run alone will not establish general or multi-week reliability. |
| [x] | Complete the detail-panel key convention in the `sniffit-ng` flow detail panel (also used by the ARP viewer): arrow keys and `j`/`k` control flow selection, `PgUp`/`PgDn` plus `Home`/`End` scroll the detail history, and `Ctrl-L` requests a full repaint. Synthetic PTY coverage passes for navigation and repaint; whole-screen stale-cell snapshot coverage remains open. Never use `Shift+PgUp`/`Shift+PgDn`, which terminals reserve for scrollback. |
| [ ] | Expand corpus-backed fuzzing, malformed-pcap coverage, and privilege/capability tests across supported Linux environments. IPv4/IPv6 raw and structured libFuzzer coverage plus a 20,000-run smoke pass are now present; sustained corpus/fault minimization and broad pcap/capability matrices remain open. |
| [ ] | Add an opt-in scanner monitor as its own decode module (separate source file, like `decode_ssh.c`). `monitor_scan_ip = 22/tcp,23/tcp` takes the same protocol-qualified port list format as `ui_priority` and names the destination ports to watch. The module collects non-local IPv4 sources that send SYN packets with no payload to a watched port and then vanish (no completed handshake or further traffic within a defined window), keeping them in a bounded, deduplicated in-memory set. If enabled in config (existing name `investigate_scanners = true`; confirm the final key name), it also performs bounded, rate-limited, cached WHOIS/geolocation lookups via a documented provider such as ipwhois.io. Define what counts as vanished, window length, log retention, third-party disclosure (lookups send observed addresses to the provider; off by default), lookup limits/failure behavior, and fixture-only tests; never make automated tests contact the provider. Treat collected addresses as unauthenticated claims because SYN-only sources can be spoofed. Stay receive-only: no probing of the collected addresses. | Partially delivered: `priority_log` JSONL writer plus offline `scripts/sniffit-ng-scanmap.py` (opt-in RDAP/ipwho.is lookups, GeoJSON); the in-UI scanner module remains open.
| [ ] | Extend the offline scanmap viewer toward optional live-session visualization and evidence correlation. Session-aware priority logs, private offline HTML/GeoJSON, and daily Mermaid exports are in local development; source-IP recurrence is not authenticated host identity or proof of scanning. Keep network lookups opt-in and retain unknown/crash/rotation gaps. Defer integrating other tools and Snort rule interpretation to a separately scoped project and do not infer signatures from priority-log headers alone. |
| [x] | Add bounded passive SSH/TCP 22 connection metadata decoding for plaintext identification banners and pre-encryption key-exchange offers. Implementation includes a 255-byte per-flow split-banner prefix and packet-local KEXINIT KEX/host-key name-list summaries; general TCP reassembly and encrypted payload interpretation remain open. Implementation includes a 255-byte per-flow split-banner prefix and packet-local KEXINIT KEX/host-key name-list summaries; general TCP reassembly and encrypted payload interpretation remain open. Implemented standalone packet-local identification-banner parsing (bounded first 255 bytes, valid SSH-major.minor-software shape, printable ASCII only), a separate raw header-only view and inbound banner metadata in retained header records. Payload bytes remain excluded from raw/header storage. Split banners, TCP stream reassembly and key-exchange offers remain unimplemented. Never attempt to decrypt or infer user-authentication credentials; usernames/passwords are encrypted after key exchange and identity investigation belongs in authorized endpoint authentication logs. |
| [ ] | Define and implement a small, explicitly mapped legacy CLI/config compatibility subset; preserve only validated, safe behavior. |
| [ ] | Add selected summary/dump output modes. Keep payload output disabled unless its existing authorization and privacy gates are satisfied. |
| [x] | Add a default-off, acknowledgment-gated all-flow packet hex and printable ASCII view with bounded in-memory history and synthetic offline/PTY tests. Encrypted traffic is displayed only as captured bytes, without decryption. |
| [x] | Add CPack generation/content checks to CI and verify install/remove on disposable Debian and RPM systems. 0.2.2 RPM/DEB artifacts, ELF `libpcap.so.1` linkage, package dependencies and executable `--help` smoke checks pass. Clean disposable Debian 12 and Fedora latest install/remove transactions pass; RPM QA required `--nodigest --nosignature` for the unsigned package, and clean distro matrix coverage remains open. |
| [x] | Fix libpcap compatibility in release packages. Target-native Debian 12 and Fedora latest matrix builds pass; Debian uses `libpcap.so.0.8` and GLIBC_2.34, Fedora uses `libpcap.so.1`; all six executables pass clean-container `--help` and removal smoke checks. Debian metadata accepts `libpcap0.8 | libpcap0.8t64`. The unsigned RPM uses `--nodigest --nosignature` for disposable QA until signing credentials are configured. |
| [x] | Decide on a project license before inviting reuse or distributing packages for general use. Project successor code, README and CPack metadata use Apache-2.0 under copyright 2026 Sonik Bhoom; the separate legacy and third-party components remain separately licensed. |
| [ ] | Obtain qualified legal review of authorized-use and anti-circumvention policy, including the DMCA warning, before broad distribution. |

### Interface Improvements

| Status | Task |
| --- | --- |
| [x] | Choose ICMP detail row width at startup from the terminal dimensions, using the available pane width while preserving aligned offsets and ASCII; define a readable fallback for narrow terminals. Pane widths select 12/8/4/2-byte rows and unit coverage passes. |
| [x] | Keep the selected flow's inspection/detail window updating continuously. Coalesce or throttle refreshes of the background connection list and traffic counts to reduce UI work, but insert newly observed sessions promptly and rank them as second priority: below configured UI-priority flows and above ordinary sessions. Preserve accurate counters in the model, selection stability, and deterministic ordering; cover responsiveness and ordering with PTY tests under sustained event load. |
| [x] | Add quick local/remote port and selected-flow filters. Keys `1`-`5` set source/destination host and port/protocol filters; `f` focuses the selected endpoint pair, `F` clears it, and `r` resets all filters. Display filtering remains separate from capture behavior. |
| [x] | Add a focus mode for the selected flow or either endpoint host, with a shortcut to apply and clear focus. `f` applies exact selected-flow endpoint pair focus and `F` clears it; unit and PTY coverage passes. |
| [ ] | Improve terminal accessibility: provide text cues in addition to color for local and priority flows, add a useful narrow-terminal fallback below 80x18, and test monochrome, low-color, resize, and screen-reader behavior where supported. `P`, `L` and `PL` row markers, 256/basic/no-SGR startup checks and 40x18/80x18 PTY coverage pass; live low-color, monochrome and screen-reader confirmation remains open. |
| [x] | Make UI priority endpoints configurable with protocol-qualified TCP/UDP port entries, defaulting to `22/tcp,23/tcp`. A flow matching either endpoint is always highlighted red. Keep matching flows ahead of ordinary flows, then sort by total observed bytes descending and endpoint order as a deterministic tie-break; validate config and cover grouping, traffic ranking, and ties. |
| [x] | Default UI priority ports `22/tcp` and `23/tcp` are highlighted red and sorted first, regardless of traffic direction. |
| [ ] | Add an in-tool config screen, opened with `c` (currently unbound), to view and change feature switches and settings and save them to the config file. Use the same keys and behaviour in `sniffit-ng` and `arpwatch-ng-tui`. Save through the existing config update code (validate first, keep `config.bak`, preserve file group and mode); write nothing until the user confirms. Settings that require an acknowledgment must ask for it explicitly and never add it automatically. Show which changes apply immediately and which need a restart. |

### Protocol Decoding Features

- The IPv4 pass extends the ICMPv4, IGMP, and DHCPv4 summaries and adds default built-in GRE outer-header, OSPFv2 header, and packet-local BGP header summaries. Option 5 selects these flows. Deeper OSPF/BGP fields, BGP TCP reassembly, and GRE inner-packet decoding remain open. DHCPv6 and OSPFv3 still need IPv6 flow support; LACP and MPLS still need non-IP Ethernet flow support before they can be offered as selectors.

| Status | Task |
| --- | --- |
| [ ] | Add bounded IPv6 parsing, then implement ICMPv6/Neighbor Discovery, DHCPv6, OSPFv3, and RIPng with malformed and truncated fixtures. IPv6 base headers and direct TCP/UDP frames integrate into Ethernet/SLL capture, family-aware flow grouping and UI formatting. Bounded Hop-by-Hop/Routing/Fragment/AH traversal, ESP/No-Next-Header classification and a 16-datagram/65,535-byte bounded fragmentation reassembler are implemented. ICMPv6 Echo/NDP summaries are packet-local. UDP/546 and UDP/547 DHCPv6 summaries cover message types, transactions and bounded relay/top-level option counts; relay addresses and option values remain hidden. IPv6 next-header 89 OSPFv3 fixed headers report type, length, router/area IDs, instance and checksum; neighbor, LSA and authentication payloads remain open. UDP/521 RIPng reports command, version and bounded 20-byte route-entry count; prefixes, route tags, next-hop values and metrics are not used for routing decisions. IPv6 payload length zero is checked for a valid Jumbo Payload Hop-by-Hop option; jumbograms are classified but transport payload and jumbo packet contents remain unsupported. Fragment data is exposed only after complete contiguous coverage and no flow event is emitted for incomplete chains. Up to two VLAN tags and the 65,535-byte all-flow record cap are covered. IPv6 jumbograms and deeper protocol details remain open. |
| [x] | Add non-IP Ethernet/link-layer parsing for ARP, LLDP/CDP, STP/RSTP, and LACP before enabling their placeholder decoders. STP/RSTP fixed BPDU headers and bounded topology state, LLDP/CDP fixed summaries, and LACP Actor/Partner/Collector fixed TLV summaries with partner-state tracking are implemented and unit-tested. LLDP/CDP identifier values and live election/topology correctness remain open. Bounded Ethernet-II/VLAN classification and active monitor state dispatch are implemented. |
| [x] | Implement the remaining routing and gateway protocols: BGP, OSPFv2, IS-IS, RIP, HSRP, and GLBP, with their framing and parser prerequisites. RIP v1/v2 and UDP/520 route observations, IS-IS LLC/adacency observations, HSRPv1 group observations and GLBP forwarder observations are implemented with bounded tables and expiry. Route correctness and live adjacency/topology truth remain evidence gaps; deeper BGP/OSPF and NLRI fields remain open. |
| [ ] | Implement bounded MPLS, GRE, IP-in-IP, VXLAN, and Geneve decoding/inner-frame dispatch with recursion and size limits. MPLS, IP-in-IP, VXLAN and Geneve fixed headers are implemented; inner-frame dispatch and recursion limits remain open. |

| [x] | Decide whether bounded TCP stream reassembly is in scope for packet-split protocol messages. Decision: defer general TCP stream reassembly. Current decoders remain packet-local; SSH banner assembly is a narrow 255-byte prefix exception; HTTP, Telnet and other TCP protocols may miss split start lines/messages. Reconsider only for a documented, authorized protocol need with per-flow sequence/retransmit/race boundaries, fixed memory/time limits, overlap policy and adversarial fixtures. |

### Protocol Decoder Backlog

The monitor's capture/parser path currently handles Ethernet or SLL plus IPv4. The separate IPv6 base-header parser is not integrated into that path. Prioritize decoders that fit the integrated foundation first, and treat IPv6 or other link types as explicit prerequisite work rather than pretending their packets are already supported.

**Next on current Ethernet/IPv4 path:**

- **HTTP/1.x over TCP:** Implemented for packet-local start lines on ports 80, 8000, and 8080. Summaries include request method/validated Host or response status and allowlisted Server/Content-Type/Content-Length; paths, cookies, authorization headers, and bodies are omitted. TCP stream reassembly is not implemented, so split start lines may be missed. `SNIFFIT_NG_CUSTOM_HTTP_DECODER_SOURCE` is an explicit build-time analyst hook; default implementation is inert, receives one bounded segment, and its output is constrained to printable ASCII.
- **Telnet over TCP:** Port 23 summaries decode packet-local IAC commands, negotiation verbs, known option names, and subnegotiation option/length. Login text and subnegotiation values are omitted. TCP stream reassembly is not implemented; incomplete or split control sequences cannot be fully interpreted from one segment.
- **DNS (UDP and TCP):** Implemented in `src/decode_dns.c`, dispatched on port 53. Flow details show labeled request/response summaries with transaction ID, opcode/status, flags, the first question, section counts, and a typed preview of the first answer (A/AAAA, name records, MX, SRV, SOA). TXT and unknown RDATA contents are hidden; all declared resource-record sections are bounds-checked. Compression pointers must be backward, and traversals are bounded. TCP uses packet-local length framing; split messages/reassembly are not supported.
- **DHCPv4 / BOOTP (UDP):** Implemented in `src/decode_dhcp4.c` on UDP ports 67/68. Reports BOOTP operation or DHCP message type, transaction ID, hardware type/address, lease duration, and option count. Option iteration is bounded; arbitrary option values are not shown. Tests cover Discover, Offer, BOOTP, and malformed option lengths.
- **NTP (UDP):** Implemented in `src/decode_ntp.c` and dispatched from UDP port 123. Flow details label client requests, server responses, symmetric-peer messages, and broadcasts, with leap/stratum status, poll/precision, and a hex reference identifier. Timestamp fields are omitted. Focused tests cover request/response summaries, short and unsupported messages, and small output buffers.
- **TLS over TCP:** Implemented for packet-local TLS records on common TLS TCP ports. Summaries include record version/type and handshake type/length only; SNI, certificates, and record contents are not decoded. No TCP stream reassembly.
- **QUIC over UDP:** Implemented on UDP/443. Reports bounded long-header version/type and connection-ID lengths or short-header payload length; IDs and protected payload are omitted.
- **RTP/RTCP over UDP:** Implemented on conventional/dynamic media ports. Reports validated RTP header/sequence/timestamp/SSRC or RTCP type/count/length; media bytes and CSRC IDs are omitted.
- **Syslog over UDP/TCP:** Implemented on port 514. Reports PRI/facility/severity and message length; message text is hidden.
- **RADIUS and TACACS+:** Implemented on common ports. Reports RADIUS code/id/declared length/attribute count and TACACS+ type/version/sequence/flags/body length; attribute and authentication data are omitted.

**After adding IPv6 parsing:**

- **ICMPv6 and Neighbor Discovery:** echo/error types plus bounded Router Solicitation/Advertisement, Neighbor Solicitation/Advertisement, and Redirect metadata; validate extension-header and option lengths.
- **DHCPv6:** message type, transaction ID, relay depth, and option codes/lengths with strict nesting and size limits.
- **OSPFv3 and RIPng:** routing-control message type, router/area identifiers, and bounded entry counts; do not infer routes from malformed or partial advertisements.

**After adding link-layer and routing protocol support:**

- **ARP:** request/reply, sender/target protocol addresses, and operation; requires an Ethernet/ARP parser path outside IPv4.
- **LLDP and optionally CDP:** chassis/port identifiers, TTL, and bounded TLV summaries; CDP is vendor-specific and should remain optional.
- **STP/RSTP and LACP:** bridge/root identifiers, port/state, actor/partner state, and bounded control TLVs; requires non-IP Ethernet protocol dispatch.
- **BGP:** message type/length and safe OPEN/KEEPALIVE/NOTIFICATION/UPDATE summaries; later expose bounded AS-path/prefix counts only after IPv4/IPv6 NLRI parsing is tested.
- **OSPFv2, IS-IS, and RIP:** control-message type, identifiers, and bounded adjacency/route-entry counts; IS-IS requires its own link-layer framing and must not be forced through IPv4 parsing.
- **HSRP/GLBP:** version, message/state, group/virtual-router ID, and priority; keep vendor-specific field handling isolated.
- **MPLS, GRE, IP-in-IP, VXLAN, and Geneve:** bounded encapsulation labels/keys/VNI and inner-frame dispatch, with recursion-depth and total-byte limits to prevent tunnel nesting abuse.

Each remaining backlog entry has an isolated placeholder source module under `src/decode_*.c`. These stubs are compiled but deliberately not called by the active dispatcher; they return "not decoded" and do not claim protocol support. Replace a stub only when its parser prerequisites and focused malformed/truncated fixtures are ready.

**Cross-cutting requirements:** Keep decoders in protocol-specific modules behind a dispatcher; expose decoder capability/status separately from payload-inspection consent; never let decoder output affect packet acceptance or flow accounting. Add IPv6, Ethernet-II protocol dispatch, and any required DLT/link-type support before claiming coverage for protocols that depend on them. Do not send probes to discover protocol support; use generated fixtures and authorized local traffic only.

## sniffit-scancap (status: in progress, target 0.1.6)

Decisions (2026-11-27): TCP SYN-only plus FIN/NULL/XMAS (and SYN+FIN/SYN+RST odd flags); metadata plus first 64 IPv4 bytes only with an exact config acknowledgment; daily rotated DB files (raw rows 7 days, aggregates 30 days) assembled offline by a Python script; DB in `<priority_log dir>/scancap/`, else `${XDG_STATE_HOME:-~/.local/state}/sniffit-ng/scancap/`; flag fingerprint changes per claimed IP and match sources sharing an identified fingerprint.

Status (2026-12-05): slices 1-4 implemented. Clang ASan/UBSan and GCC Release suites pass 31 tests (live loopback skipped without `CAP_NET_RAW`); the user also ran live capture on `ppp0`, with daily records observed across Dec 3-5. This confirms live recording, not 30-day retention, long-run growth, or behaviour under floods.

Parked: in-UI database status line (failures are reported only on exit, priority medium); configurable retention/raw days and size caps (constants for now, low); IPv6 scan classification (needs IPv6 parser, medium); cross-file fingerprint correlation in assembled reports (daily aggregates are included, but the report does not yet rebuild the source/fingerprint index from them, low).

Receive-only frontend showing only scan-style traffic, with a 30-day SQLite history correlated by *claimed* (unauthenticated) source IPv4.

| Slice | Deliverable | Pass/fail check |
|---|---|---|
| 1 | Packet classifier `src/scan_classify.c` (TCP SYN-only, FIN/NULL/XMAS/odd flags, ICMP echo/timestamp/addr-mask, ICMP time-exceeded/unreachable with quoted-header decode, UDP to closed-style high ports/traceroute 33434-33534); `SN_UI_SERVICE_SCAN` profile; `sniffit-scancap` CMake target | Offline pcap fixtures (valid, truncated, malformed, EOF) classify exactly; non-scan flows hidden |
| 2 | `src/scan_db.c` SQLite recorder: `<priority_log_dir>/scancap/scancap.sqlite3`, dirs 0700/file 0600, WAL, bounded synchronous batches on the capture thread, prepared statements only, metadata only (no payload) | Synthetic tests: schema create/reopen, correlation across sessions/days, retention purge at 30 days, disk-full/locked DB does not stop capture |
| 3 | Scan detail view: simplified one-line summary + full header decode (IP/TCP/ICMP/UDP fields, ICMP-quoted inner header), reusing bounded hex ring | PTY render test with fixture data at 80x24 and wide terminals |
| 4 | `scripts/sniffit-scancap-assemble.py` offline assembly/report (per-source days, event counts, shared fingerprints); docs and install | Assembler runs against test DB; inputs read-only and no network lookups |

Correlation keys per claimed source: IPv4, first/last seen, distinct days, sessions, per-day/per-dst-port/per-kind counts, observed TTL/IP-ID/TCP window/MSS/options fingerprint, ICMP id. Raw per-packet rows are capped (rate limit + daily cap) and aggregated after N days to bound size.
