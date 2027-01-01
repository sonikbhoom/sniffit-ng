# Sniffit NG Long-Term Stability Test Plan

Status: **prepared, not started** (2027-01-01).

## Goal

Measure whether the installed 0.2.6.5 programs run for 30 days without crashing, leaking memory or file descriptors, or needing a restart.

## Setup

- **Host:** a separate Fedora 44 machine that will not have hardware work during the run.
- **Build:** the installed release RPM. Do not upgrade, reinstall or rebuild it during the run.
- **Duration:** 30 days (proposed).
- **Interfaces:** `<wan>` is the internet-facing interface and `<lan>` the local network interface. Monitor only networks you own or are authorized to monitor.

| Program | Interface |
|---|---|
| `sniffit-ng` | `<wan>` |
| `sniffit-scancap` | `<wan>` |
| `arpwatch-ng-tui` | `<lan>` |
| `sniffit-lan` | `<lan>` |
| `sniffit-dns` | `<lan>` |
| `sniffit-routing` | `<lan>` |

`sniffit-ng-scanmap` and `sniffit-scancap-assemble` are offline tools and are not part of the run.

## Tools

| Script | Purpose |
|---|---|
| `scripts/sniffit-ng-soak.sh` | Preflight, install, start, status, report and uninstall |
| `scripts/sniffit-ng-perf.sh` | Sampler run by root's cron every 5 minutes |

Keep both scripts in the same directory on the test host.

## Measurements

Each sample records, per program:

- **Identity:** program, interface, PID, process start time, whether it is running, and whether its binary was replaced.
- **Resources:** CPU, resident, peak and virtual memory, threads and open file descriptors.
- **Traffic:** interface received and dropped packet counts. These are not each program's own capture counters.
- **Host:** load, available memory, swap, size of the ARP logs and scan database, and free disk space.

The report adds program starts and exits, core dumps and related kernel messages. Samples are kept in `/var/log/sniffit-ng-perf/`.

## Pass criteria (proposed, confirm before starting)

| Check | Pass |
|---|---|
| Crashes, core dumps, out-of-memory kills | None |
| Unplanned exits or restarts | None |
| Resident memory | Grows less than 5% after the first 24 hours |
| Threads and file descriptors | No upward trend |
| Samples | At least 99% of the expected 288 per program per day |
| Disk | Free space stays above 50 GB |
| Interface | Responsive at each weekly check |

The report gives minimum, average and maximum values. Judge memory growth, trends and sample coverage from `perf.csv`.

## Procedure

### 1. Prepare

```sh
cd ~/sniffit-private/soak
bin/sniffit-ng-soak.sh preflight
sudo systemctl stop dnf5-automatic.timer
sudo loginctl enable-linger "$USER"
```

Stopping the timer prevents automatic updates and reboots. A reboot turns it back on.

### 2. Start

```sh
sudo bin/sniffit-ng-soak.sh install
bin/sniffit-ng-soak.sh start --wan <wan> --lan <lan>
tmux attach -t soak
```

Answer any startup prompt in each window. `Ctrl-b n` moves to the next window and `Ctrl-b d` detaches. Quit any copy of a program that is already running outside `tmux`, so that the run starts clean.

After 10 minutes, confirm that all six programs appear:

```sh
sudo bin/sniffit-ng-soak.sh report
```

### 3. Check weekly

```sh
bin/sniffit-ng-soak.sh status
sudo bin/sniffit-ng-soak.sh report
```

Attach to `tmux` and confirm that each screen still responds to keys.

### 4. Finish

1. Run the final report and save its output.
2. Copy `/var/log/sniffit-ng-perf/` and `~/sniffit-private/soak/events.log` somewhere private.
3. Quit each program.
4. Remove the sampler and restore updates:

```sh
sudo bin/sniffit-ng-soak.sh uninstall
sudo systemctl start dnf5-automatic.timer
```

## Interruptions

- A crash or hang is a failure. Save the report and core dump before restarting anything.
- A reboot or upgrade ends the run. Record the cause and start a new 30-day period.
- Nothing restarts automatically.

## Limits

- The results apply to one build, one host and its traffic during the run.
- Five-minute sampling can miss short spikes.
- The `sniffit-lan`, `sniffit-dns` and `sniffit-routing` programs are display profiles over shared code, so they are not independent evidence.
- Quiet protocols may receive little or no traffic.

## Current state

- [x] Scripts written and syntax-checked
- [x] Sampling and preflight tried without `sudo`
- [x] Scripts copied to the test host
- [ ] Confirm duration and pass criteria
- [ ] Test `install`, `start` and `report`
- [ ] Start the run and record the date
- [x] Commit the scripts and this plan
