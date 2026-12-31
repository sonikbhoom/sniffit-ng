#!/usr/bin/env bash
set -Eeuo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source_dir=$(cd -- "$script_dir/.." && pwd)
private_root=${SNIFFIT_PRIVATE_ROOT:-"$HOME/sniffit-private"}
output_root="$private_root/package-matrix"

usage() {
    cat >&2 <<'EOF'
Usage: scripts/test-package-matrix.sh [--all|--debian12|--fedora]

Build target-native packages in disposable containers and smoke-test install,
--help, removal and ELF dependencies. Output stays under:
  ~/sniffit-private/package-matrix
EOF
}

runtime=""
for candidate in podman docker; do
    if command -v "$candidate" >/dev/null 2>&1; then
        runtime=$candidate
        break
    fi
done
[[ -n "$runtime" ]] || { printf 'podman or docker is required\n' >&2; exit 2; }

mode=${1:---all}
case "$mode" in
    --all|--debian12|--fedora) ;;
    --help|-h) usage; exit 0 ;;
    *) usage; exit 2 ;;
esac

mkdir -p "$output_root"
private_root=$(realpath -m -- "$output_root")
source_dir=$(realpath -- "$source_dir")
mount_volume=":ro,Z"

run_debian12() {
    local work="$output_root/debian12"
    mkdir -p "$work/build" "$work/packages"
    printf '== Debian 12 target-native build ==\n'
    "$runtime" run --rm -i \
        -v "$source_dir:/src$mount_volume" \
        -v "$work:/work:Z" \
        debian:bookworm-slim sh -s <<'SH'
set -e
apt-get update >/dev/null
apt-get install -y -qq cmake ninja-build pkg-config g++ libpcap-dev libncurses-dev libcurl4-openssl-dev libsqlite3-dev dpkg-dev rpm file binutils >/dev/null
mkdir -p /work/build /work/packages
cmake -S /src -B /work/build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build /work/build --target apps --parallel
cpack --config /work/build/CPackConfig.cmake -G DEB
mkdir -p /work/packages
find /work/build/packages -maxdepth 1 -type f -name '*.deb' -exec cp -f {} /work/packages/ \;
package=$(find /work/packages -maxdepth 1 -name '*.deb' -print -quit)
dpkg -i "$package" >/dev/null 2>&1 || true
apt-get install -y -qq -f >/dev/null
test "$(stat -c '%a %U:%G' /usr/bin/sniffit-ng)" = '750 root:sniffit'
getcap /usr/bin/sniffit-ng | grep -q 'cap_net_raw=p'
count=0
for exe in /usr/bin/sniffit-ng /usr/bin/sniffit-dns /usr/bin/sniffit-lan /usr/bin/sniffit-routing /usr/bin/sniffit-scancap /usr/bin/arpwatch-ng-tui
do
    test -x "$exe"
    "$exe" --help >/dev/null 2>&1
    count=$((count + 1))
done
soname=$(readelf -d /usr/bin/sniffit-ng | awk '/NEEDED.*libpcap/{print $NF}')
printf 'Debian 12: executables=%s libpcap=%s\n' "$count" "$soname"
readelf --version-info /usr/bin/sniffit-ng | awk '/GLIBC_[0-9]/ {print}' | sort -u | tail -n 5
dpkg -r sniffit-ng >/dev/null
SH
}

run_fedora() {
    local work="$output_root/fedora"
    mkdir -p "$work/build" "$work/packages"
    printf '== Fedora latest target-native build ==\n'
    "$runtime" run --rm -i \
        -v "$source_dir:/src$mount_volume" \
        -v "$work:/work:Z" \
        fedora:latest sh -s <<'SH'
set -e
dnf install -y -q cmake ninja-build gcc pkgconf-pkg-config libpcap-devel ncurses-devel libcurl-devel sqlite-devel rpm-build file binutils >/dev/null
mkdir -p /work/build /work/packages
cmake -S /src -B /work/build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build /work/build --target apps --parallel
cpack --config /work/build/CPackConfig.cmake -G RPM
mkdir -p /work/packages
find /work/build/packages -maxdepth 1 -type f -name '*.rpm' -exec cp -f {} /work/packages/ \;
package=$(find /work/packages -maxdepth 1 -name '*.rpm' -print -quit)
dnf install -y -q python3 libpcap ncurses-libs libcurl sqlite-libs >/dev/null
rpm -Uvh --nodigest --nosignature "$package" >/dev/null
rpm -V sniffit-ng
test "$(stat -c '%a %U:%G' /usr/bin/sniffit-ng)" = '750 root:sniffit'
count=0
for exe in /usr/bin/sniffit-ng /usr/bin/sniffit-dns /usr/bin/sniffit-lan /usr/bin/sniffit-routing /usr/bin/sniffit-scancap /usr/bin/arpwatch-ng-tui
do
    test -x "$exe"
    "$exe" --help >/dev/null 2>&1
    count=$((count + 1))
done
soname=$(readelf -d /usr/bin/sniffit-ng | awk '/NEEDED.*libpcap/{print $NF}')
printf 'Fedora latest: executables=%s libpcap=%s\n' "$count" "$soname"
rpm -e sniffit-ng >/dev/null
SH
}

case "$mode" in
    --all) run_debian12; run_fedora ;;
    --debian12) run_debian12 ;;
    --fedora) run_fedora ;;
esac

printf 'Matrix artifacts: %s\n' "$output_root"
