#!/usr/bin/env bash
# Set up and report a long-running stability test of the installed Sniffit NG programs.
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
sampler_source=$script_dir/sniffit-ng-perf.sh
sampler=/usr/local/sbin/sniffit-ng-perf.sh
cron_file=/etc/cron.d/sniffit-ng-perf
log_dir=/var/log/sniffit-ng-perf
session=soak

user=${SUDO_USER:-$(id -un)}
user_home=$(getent passwd "$user" | cut -d: -f6)
soak_dir=$user_home/sniffit-private/soak
events=$soak_dir/events.log

usage() {
    cat <<'EOF'
Usage: sniffit-ng-soak.sh COMMAND [--wan IFACE] [--lan IFACE]

  preflight          Check the host; changes nothing
  install            (sudo) Install the sampler and its 5-minute cron job
  start              Start missing programs in a tmux session named "soak"
                     (--wan runs sniffit-ng, sniffit-scancap;
                      --lan runs arpwatch-ng-tui, sniffit-lan, sniffit-dns, sniffit-routing)
  status             Show running programs and the newest samples
  report             (sudo) Summary, exits and crashes since the start
  uninstall          (sudo) Remove the cron job and sampler; logs are kept
EOF
}

die() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

need_root() {
    [[ $EUID -eq 0 ]] || die "run with sudo: sudo $0 $command"
}

command=${1:-}
[[ $# -gt 0 ]] && shift
wan=""
lan=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --wan|--lan)
            [[ $# -ge 2 && $2 =~ ^[A-Za-z0-9._-]{1,15}$ ]] || die "$1 needs an interface name"
            [[ -e /sys/class/net/$2 ]] || die "no such interface: $2"
            if [[ $1 == --wan ]]; then wan=$2; else lan=$2; fi
            shift 2
            ;;
        *) die "unknown option: $1" ;;
    esac
done

data_dirs() {
    local config=$user_home/.config/arpwatch-ng/config arp_dir=""
    if [[ -r $config ]]; then
        arp_dir=$(sed -n 's/^[[:space:]]*log_directory[[:space:]]*=[[:space:]]*//p' "$config" | sed -n 1p)
        arp_dir=${arp_dir/#\~/$user_home}
    fi
    printf '%s:%s' "$arp_dir" "$user_home/.local/state/sniffit-ng/scancap"
}

running_on() {
    ps -C "$1" -o args= 2>/dev/null | grep -qE -- "--interface $2( |\$)"
}

preflight() {
    local program path
    printf 'Programs:\n'
    for program in sniffit-ng sniffit-dns sniffit-lan sniffit-routing sniffit-scancap arpwatch-ng-tui; do
        path=/usr/bin/$program
        if [[ -x $path ]]; then
            printf '  ok       %s  %s\n' "$program" "$(getcap "$path" | awk '{print $2}')"
        else
            printf '  MISSING  %s (not installed, or you are not in group sniffit)\n' "$program"
        fi
    done
    printf 'Package:  %s\n' "$(rpm -q sniffit-ng 2>/dev/null || echo 'not an RPM install')"
    printf 'Tools:    tmux %s, cron %s\n' \
        "$(command -v tmux >/dev/null && echo ok || echo MISSING)" \
        "$(systemctl is-active crond 2>/dev/null || true)"
    printf 'Suspend:  %s\n' "$(systemctl is-enabled suspend.target 2>/dev/null || true)"
    if systemctl is-active --quiet dnf5-automatic.timer 2>/dev/null; then
        printf 'WARNING:  dnf5-automatic.timer is active; updates or a reboot can interrupt the test.\n'
        printf '          To pause it for the test: sudo systemctl stop dnf5-automatic.timer\n'
        printf '          Afterwards:               sudo systemctl start dnf5-automatic.timer\n'
    fi
    printf 'Running:\n'
    ps -C sniffit-ng,sniffit-dns,sniffit-lan,sniffit-routing,sniffit-scancap,arpwatch-ng-tui \
        -o pid=,lstart=,args= || printf '  none\n'
}

install_sampler() {
    need_root
    [[ -r $sampler_source ]] || die "missing $sampler_source"
    local dirs
    dirs=$(data_dirs)
    # cron treats % and whitespace specially
    [[ $dirs =~ ^[A-Za-z0-9._/:-]+$ ]] || die "unsupported characters in data directory paths"
    install -o root -g root -m 0755 "$sampler_source" "$sampler"
    install -d -o root -g root -m 0700 "$log_dir"
    printf '*/5 * * * * root SNIFFIT_NG_PERF_DIR=%s SNIFFIT_NG_PERF_DATA_DIRS=%s SNIFFIT_NG_PERF_KEEP=10 %s >/dev/null 2>&1\n' \
        "$log_dir" "$dirs" "$sampler" > "$cron_file"
    chmod 0644 "$cron_file"
    printf 'Installed %s and %s\nRecording size of: %s\n' "$sampler" "$cron_file" "$dirs"
}

start_one() {
    local program=$1 iface=$2 extra=${3:-} run
    if [[ ! -x /usr/bin/$program ]]; then
        printf 'skip %s: not executable\n' "$program"
        return 0
    fi
    if running_on "$program" "$iface"; then
        printf 'keep %s on %s: already running\n' "$program" "$iface"
        return 0
    fi
    run="/usr/bin/$program --interface $iface $extra; status=\$?; "
    run+="echo \"\$(date -Iseconds) exit $program@$iface status=\$status\" >> '$events'; exec bash"
    if tmux has-session -t "$session" 2>/dev/null; then
        tmux new-window -d -t "$session:" -n "$program" "$run"
    else
        tmux new-session -d -s "$session" -x 200 -y 50 -n "$program" "$run"
    fi
    printf '%s start %s@%s\n' "$(date -Iseconds)" "$program" "$iface" >> "$events"
    printf 'started %s on %s\n' "$program" "$iface"
}

start_programs() {
    [[ $EUID -ne 0 ]] || die "run start as your normal user, not with sudo"
    [[ -n $wan || -n $lan ]] || die "give --wan and/or --lan"
    command -v tmux >/dev/null || die "tmux is not installed"
    umask 077
    mkdir -p "$soak_dir"
    printf '%s version %s\n' "$(date -Iseconds)" "$(rpm -q sniffit-ng 2>/dev/null || echo unknown)" >> "$events"
    (cd "$user_home" && sha256sum /usr/bin/sniffit-{ng,dns,lan,routing,scancap} /usr/bin/arpwatch-ng-tui) \
        >> "$events" 2>/dev/null || true
    if [[ -n $wan ]]; then
        start_one sniffit-ng "$wan"
        start_one sniffit-scancap "$wan"
    fi
    if [[ -n $lan ]]; then
        start_one arpwatch-ng-tui "$lan" --tui
        start_one sniffit-lan "$lan"
        start_one sniffit-dns "$lan"
        start_one sniffit-routing "$lan"
    fi
    printf '\nAttach with: tmux attach -t %s   (answer any startup prompt in each window,\n' "$session"
    printf 'switch windows with Ctrl-b n, detach with Ctrl-b d)\n'
}

status() {
    preflight | sed -n '/^Running:/,$p'
    printf '\nEvents:\n'
    tail -n 8 "$events" 2>/dev/null || printf '  none\n'
}

report() {
    need_root
    [[ -r $log_dir/perf.csv ]] || die "no samples yet in $log_dir"
    SNIFFIT_NG_PERF_DIR=$log_dir SNIFFIT_NG_PERF_KEEP=10 "$sampler" summary
    printf '\n== Program starts and exits ==\n'
    grep -E ' (start|exit|version) ' "$events" 2>/dev/null || printf 'none recorded\n'
    local since
    since=$(awk -F, 'NR > 1 {print substr($1, 1, 10); exit}' "$(ls -v "$log_dir"/perf.csv* | tail -n 1)")
    printf '\n== Core dumps since %s ==\n' "$since"
    coredumpctl list --since "$since" --no-pager 2>/dev/null | grep -E 'sniffit|arpwatch' || printf 'none\n'
    printf '\n== Kernel messages ==\n'
    journalctl -k --since "$since" --no-pager 2>/dev/null | grep -iE 'sniffit|arpwatch|out of memory' || printf 'none\n'
}

uninstall_sampler() {
    need_root
    rm -f -- "$cron_file" "$sampler"
    printf 'Removed the cron job and sampler. Logs remain in %s\n' "$log_dir"
}

case "$command" in
    preflight) preflight ;;
    install) install_sampler ;;
    start) start_programs ;;
    status) status ;;
    report) report ;;
    uninstall) uninstall_sampler ;;
    -h|--help|"") usage ;;
    *) usage >&2; exit 2 ;;
esac
