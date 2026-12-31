#!/usr/bin/env bash
# Check Sniffit NG build prerequisites by capability, report missing packages, then build.
# Kept bash 3.2 compatible for macOS: no associative arrays, mapfile or ${var,,}.
set -Eeuo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source_dir=$(cd -- "$script_dir/.." && pwd)

usage() {
    cat <<'EOF'
Usage: scripts/build-sniffit-ng.sh [options]

Detect build prerequisites by capability (commands and pkg-config modules, any
version), report missing packages for this platform with an install command,
then configure, build and test Sniffit NG.

Options:
  --check             Only report prerequisites; exit 1 if a required one is missing
  --list-platforms    Show supported platform families and mapping status
  --build-dir DIR     Build directory (default: under $SNIFFIT_PRIVATE_ROOT/builds,
                      ~/sniffit-private/builds if it exists, otherwise ./build)
  --build-type TYPE   Release (default), Debug, RelWithDebInfo or MinSizeRel
  --compiler CC       C compiler (default: $CC, then cc, gcc, clang)
  --sanitize          Enable ASan/UBSan (defaults the build type to Debug)
  --no-tests          Skip building and running tests
  --package           Also build the native package (RPM, DEB or TGZ) in a tests-disabled tree
  --jobs N            Parallel build jobs (default: CPU count)
  -h, --help          Show this help

Exit status: 0 success, 1 missing prerequisites, 2 usage error, other: build or test failure.
EOF
}

die_usage() {
    printf 'error: %s (see --help)\n' "$1" >&2
    exit 2
}

mode=build
build_dir=""
build_type=Release
build_type_set=0
compiler=${CC:-}
sanitize=0
run_tests=1
make_packages=0
jobs=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --check) mode=check; shift ;;
        --list-platforms) mode=list; shift ;;
        --build-dir) [[ $# -ge 2 ]] || die_usage "--build-dir needs a value"; build_dir=$2; shift 2 ;;
        --build-type) [[ $# -ge 2 ]] || die_usage "--build-type needs a value"; build_type=$2; build_type_set=1; shift 2 ;;
        --compiler) [[ $# -ge 2 ]] || die_usage "--compiler needs a value"; compiler=$2; shift 2 ;;
        --sanitize) sanitize=1; shift ;;
        --no-tests) run_tests=0; shift ;;
        --package) make_packages=1; shift ;;
        --jobs) [[ $# -ge 2 ]] || die_usage "--jobs needs a value"; jobs=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die_usage "unknown option: $1" ;;
    esac
done

case "$build_type" in
    Release|Debug|RelWithDebInfo|MinSizeRel) ;;
    *) die_usage "unsupported build type: $build_type" ;;
esac
if [[ $sanitize -eq 1 && $build_type_set -eq 0 ]]; then
    build_type=Debug
fi
if [[ -n $jobs && ! $jobs =~ ^[1-9][0-9]*$ ]]; then
    die_usage "--jobs must be a positive integer"
fi

have() {
    command -v "$1" >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
# Platform detection and package mappings. Add a family here to support it.
# ---------------------------------------------------------------------------

platform_id=unknown
platform_name=$(uname -s)
platform_family=unknown
package_manager=""

detect_platform() {
    local ids
    case "$(uname -s)" in
        Darwin)
            platform_id=macos
            platform_family=macos
            platform_name="macOS $(sw_vers -productVersion 2>/dev/null || true)"
            package_manager=brew
            ;;
        Linux)
            if [[ ! -r /etc/os-release ]]; then
                platform_id=linux
                return 0
            fi
            # shellcheck disable=SC1091
            platform_id=$(. /etc/os-release; printf '%s' "${ID:-linux}")
            # shellcheck disable=SC1091
            platform_name=$(. /etc/os-release; printf '%s' "${PRETTY_NAME:-Linux}")
            # shellcheck disable=SC1091
            ids=" $(. /etc/os-release; printf '%s %s' "${ID:-}" "${ID_LIKE:-}") "
            case "$ids" in
                *" fedora "*|*" rhel "*|*" centos "*) platform_family=fedora; package_manager=dnf ;;
                *" suse "*|*" opensuse "*) platform_family=suse; package_manager=zypper ;;
                *" debian "*|*" ubuntu "*) platform_family=debian; package_manager=apt-get ;;
                *" arch "*) platform_family=arch; package_manager=pacman ;;
                *" alpine "*) platform_family=alpine; package_manager=apk ;;
            esac
            ;;
    esac
}

mapping_status() {
    case "$1" in
        fedora) printf 'verified (Fedora 44 build host)' ;;
        debian) printf 'mapped (names match the Debian 12 package-matrix build)' ;;
        macos) printf 'experimental (untested; live capture is Linux-only)' ;;
        *) printf 'mapped (untested)' ;;
    esac
}

# Package that provides a capability key on the current platform family.
package_for() {
    case "$platform_family:$1" in
        fedora:compiler) printf 'gcc' ;;
        fedora:cmake) printf 'cmake' ;;
        fedora:ninja) printf 'ninja-build' ;;
        fedora:pkg-config) printf 'pkgconf-pkg-config' ;;
        fedora:libpcap) printf 'libpcap-devel' ;;
        fedora:ncursesw) printf 'ncurses-devel' ;;
        fedora:libcurl) printf 'libcurl-devel' ;;
        fedora:sqlite3) printf 'sqlite-devel' ;;
        fedora:python3) printf 'python3' ;;
        fedora:rpmbuild) printf 'rpm-build' ;;

        suse:compiler) printf 'gcc' ;;
        suse:cmake) printf 'cmake' ;;
        suse:ninja) printf 'ninja' ;;
        suse:pkg-config) printf 'pkgconf-pkg-config' ;;
        suse:libpcap) printf 'libpcap-devel' ;;
        suse:ncursesw) printf 'ncurses-devel' ;;
        suse:libcurl) printf 'libcurl-devel' ;;
        suse:sqlite3) printf 'sqlite3-devel' ;;
        suse:python3) printf 'python3' ;;
        suse:rpmbuild) printf 'rpm-build' ;;

        debian:compiler) printf 'gcc' ;;
        debian:cmake) printf 'cmake' ;;
        debian:ninja) printf 'ninja-build' ;;
        debian:pkg-config) printf 'pkg-config' ;;
        debian:libpcap) printf 'libpcap-dev' ;;
        debian:ncursesw) printf 'libncurses-dev' ;;
        debian:libcurl) printf 'libcurl4-openssl-dev' ;;
        debian:sqlite3) printf 'libsqlite3-dev' ;;
        debian:python3) printf 'python3' ;;
        debian:dpkg-deb) printf 'dpkg-dev' ;;

        arch:compiler) printf 'gcc' ;;
        arch:cmake) printf 'cmake' ;;
        arch:ninja) printf 'ninja' ;;
        arch:pkg-config) printf 'pkgconf' ;;
        arch:libpcap) printf 'libpcap' ;;
        arch:ncursesw) printf 'ncurses' ;;
        arch:libcurl) printf 'curl' ;;
        arch:sqlite3) printf 'sqlite' ;;
        arch:python3) printf 'python' ;;

        alpine:compiler) printf 'build-base' ;;
        alpine:cmake) printf 'cmake' ;;
        alpine:ninja) printf 'samurai' ;;
        alpine:pkg-config) printf 'pkgconf' ;;
        alpine:libpcap) printf 'libpcap-dev' ;;
        alpine:ncursesw) printf 'ncurses-dev' ;;
        alpine:libcurl) printf 'curl-dev' ;;
        alpine:sqlite3) printf 'sqlite-dev' ;;
        alpine:python3) printf 'python3' ;;

        macos:cmake) printf 'cmake' ;;
        macos:ninja) printf 'ninja' ;;
        macos:pkg-config) printf 'pkgconf' ;;
        macos:libpcap) printf 'libpcap' ;;
        macos:ncursesw) printf 'ncurses' ;;
        macos:libcurl) printf 'curl' ;;
        macos:sqlite3) printf 'sqlite' ;;
        macos:python3) printf 'python' ;;
    esac
}

# Version-independent install target where the package manager supports pkg-config provides.
provide_for() {
    case "$package_manager:$1" in
        dnf:libpcap|zypper:libpcap) printf 'pkgconfig(libpcap)' ;;
        dnf:ncursesw|zypper:ncursesw) printf 'pkgconfig(ncursesw)' ;;
        dnf:libcurl|zypper:libcurl) printf 'pkgconfig(libcurl)' ;;
        dnf:sqlite3|zypper:sqlite3) printf 'pkgconfig(sqlite3)' ;;
    esac
}

install_command() {
    case "$package_manager" in
        dnf) printf 'sudo dnf install %s' "$*" ;;
        zypper) printf 'sudo zypper install %s' "$*" ;;
        apt-get) printf 'sudo apt-get update && sudo apt-get install %s' "$*" ;;
        pacman) printf 'sudo pacman -S --needed %s' "$*" ;;
        apk) printf 'sudo apk add %s' "$*" ;;
        brew) printf 'brew install %s' "$*" ;;
        *) printf '%s' "$*" ;;
    esac
}

# Native package generator for --package; RPM/DEB built elsewhere are not target-native.
native_package_generator() {
    case "$platform_family" in
        fedora|suse) printf 'RPM' ;;
        debian) printf 'DEB' ;;
        *) printf 'TGZ' ;;
    esac
}

# Homebrew keeps these formulae keg-only, so pkg-config needs their paths.
prepare_platform_env() {
    local formula prefix
    if [[ $platform_family != macos ]] || ! have brew; then
        return 0
    fi
    for formula in libpcap ncurses curl sqlite; do
        prefix=$(brew --prefix "$formula" 2>/dev/null || true)
        if [[ -n $prefix && -d $prefix/lib/pkgconfig ]]; then
            PKG_CONFIG_PATH="$prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
        fi
    done
    export PKG_CONFIG_PATH
}

list_platforms() {
    local family manager
    printf '%-8s %-8s %s\n' FAMILY MANAGER STATUS
    for family in fedora suse debian arch alpine macos; do
        case "$family" in
            fedora) manager=dnf ;;
            suse) manager=zypper ;;
            debian) manager=apt-get ;;
            arch) manager=pacman ;;
            alpine) manager=apk ;;
            macos) manager=brew ;;
        esac
        printf '%-8s %-8s %s\n' "$family" "$manager" "$(mapping_status "$family")"
    done
}

# ---------------------------------------------------------------------------
# Prerequisite checks
# ---------------------------------------------------------------------------

missing_required=()
missing_optional=()
missing_provides=()
missing_unmapped=()
extra_hints=()
required_missing_count=0
cc_path=""
pkg_config=""
generator=""
found_path=""

report() {
    printf '  %-10s %-26s %s\n' "$1" "$2" "$3"
}

display_package() {
    local package
    package=$(package_for "$1")
    if [[ -n $package ]]; then
        printf '%s' "$package"
    elif [[ $platform_family == macos && $1 == compiler ]]; then
        printf 'Xcode Command Line Tools'
    else
        printf 'no package mapping'
    fi
}

record_missing() {
    local level=$1 key=$2 package provide
    package=$(package_for "$key")
    provide=$(provide_for "$key")
    if [[ $level == required ]]; then
        required_missing_count=$((required_missing_count + 1))
    fi
    if [[ -z $package ]]; then
        if [[ $platform_family == macos && $key == compiler ]]; then
            extra_hints+=("xcode-select --install")
        else
            missing_unmapped+=("$key")
        fi
        return 0
    fi
    if [[ $level == required ]]; then
        missing_required+=("$package")
    else
        missing_optional+=("$package")
    fi
    if [[ -n $provide ]]; then
        missing_provides+=("'$provide'")
    fi
    return 0
}

first_line() {
    "$@" 2>/dev/null | sed -n 1p || true
}

find_command() {
    local candidate
    found_path=""
    for candidate in "$@"; do
        found_path=$(command -v "$candidate" 2>/dev/null || true)
        if [[ -n $found_path ]]; then
            return 0
        fi
    done
    return 0
}

check_compiler() {
    if [[ -n $compiler ]]; then
        find_command "$compiler"
    else
        find_command cc gcc clang
    fi
    cc_path=$found_path
    if [[ -n $cc_path ]]; then
        report "[ok]" "C compiler" "$cc_path ($(first_line "$cc_path" --version))"
    else
        report "[missing]" "C compiler" "${compiler:-cc, gcc or clang} -> $(display_package compiler)"
        record_missing required compiler
    fi
}

check_tool() {
    local level=$1 key=$2 label=$3
    shift 3
    find_command "$@"
    if [[ -n $found_path ]]; then
        report "[ok]" "$label" "$found_path ($(first_line "$found_path" --version))"
    elif [[ $level == required ]]; then
        report "[missing]" "$label" "$1 -> $(display_package "$key")"
        record_missing required "$key"
    else
        report "[optional]" "$label" "$1 not found -> $(display_package "$key")"
        record_missing optional "$key"
    fi
}

check_build_tool() {
    if have ninja; then
        generator=Ninja
        report "[ok]" "Build tool" "$(command -v ninja) ($(first_line ninja --version))"
    elif have make; then
        generator="Unix Makefiles"
        report "[ok]" "Build tool" "$(command -v make) (ninja is faster -> $(display_package ninja))"
        record_missing optional ninja
    else
        report "[missing]" "Build tool" "ninja or make -> $(display_package ninja)"
        record_missing required ninja
    fi
}

check_module() {
    local key=$1 module=$2 label=$3
    if [[ -z $pkg_config ]]; then
        report "[unknown]" "$label" "pkg-config unavailable -> $(display_package "$key")"
        record_missing required "$key"
    elif "$pkg_config" --exists "$module"; then
        report "[ok]" "$label" "pkg-config $module $("$pkg_config" --modversion "$module" 2>/dev/null || true)"
    else
        report "[missing]" "$label" "pkg-config $module -> $(display_package "$key")"
        record_missing required "$key"
    fi
}

check_package_tool() {
    case "$(native_package_generator)" in
        RPM) check_tool required rpmbuild "RPM packaging" rpmbuild ;;
        DEB) check_tool required dpkg-deb "DEB packaging" dpkg-deb ;;
        *) report "[ok]" "Packaging" "TGZ archive via cpack" ;;
    esac
}

check_prerequisites() {
    printf '\nRequired:\n'
    check_compiler
    check_tool required cmake "CMake" cmake
    check_build_tool
    check_tool required pkg-config "pkg-config" pkg-config pkgconf
    pkg_config=$found_path
    check_module libpcap libpcap "libpcap"
    check_module ncursesw ncursesw "ncursesw"
    check_module libcurl libcurl "libcurl"
    check_module sqlite3 sqlite3 "SQLite 3"
    if [[ $make_packages -eq 1 ]]; then
        check_package_tool
    fi
    printf '\nOptional:\n'
    check_tool optional python3 "Python 3 (scanmap tools)" python3
    printf '\nMinimum versions (CMake 3.16, SQLite 3.31) are enforced by CMake when configuring.\n'
}

print_platform() {
    printf 'Platform: %s\n' "$platform_name"
    printf 'Family:   %s, package manager %s, mapping %s\n' \
        "$platform_family" "${package_manager:-unknown}" "$(mapping_status "$platform_family")"
    if [[ $platform_family == macos ]]; then
        printf 'Note: macOS is experimental; Sniffit NG is developed and tested on Linux.\n'
    elif [[ $platform_family == unknown ]]; then
        printf 'Note: no package mapping for this platform; install equivalents of the missing items.\n'
    fi
}

print_summary() {
    local hint
    printf '\n'
    if [[ $required_missing_count -eq 0 ]]; then
        printf 'All required prerequisites found.\n'
    else
        printf '%d required prerequisite(s) missing.\n' "$required_missing_count"
    fi
    if [[ ${#missing_required[@]} -gt 0 ]]; then
        printf 'Install required packages with:\n  %s\n' "$(install_command "${missing_required[@]}")"
    fi
    if [[ ${#missing_provides[@]} -gt 0 ]]; then
        printf 'Or install libraries by capability, independent of version:\n  %s\n' \
            "$(install_command "${missing_provides[@]}")"
    fi
    if [[ ${#missing_optional[@]} -gt 0 ]]; then
        printf 'Optional packages:\n  %s\n' "$(install_command "${missing_optional[@]}")"
    fi
    if [[ ${#extra_hints[@]} -gt 0 ]]; then
        for hint in "${extra_hints[@]}"; do
            printf 'Also run:\n  %s\n' "$hint"
        done
    fi
    if [[ ${#missing_unmapped[@]} -gt 0 ]]; then
        printf 'Install your platform equivalents of: %s\n' "${missing_unmapped[*]}"
    fi
}

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

cpu_count() {
    getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || printf '2'
}

default_build_root() {
    if [[ -n ${SNIFFIT_PRIVATE_ROOT:-} ]]; then
        printf '%s/builds' "$SNIFFIT_PRIVATE_ROOT"
    elif [[ -d $HOME/sniffit-private ]]; then
        printf '%s/sniffit-private/builds' "$HOME"
    else
        printf '%s/build' "$source_dir"
    fi
}

on_off() {
    if [[ $1 -eq 1 ]]; then printf 'ON'; else printf 'OFF'; fi
}

print_loopback_hint() {
    local test_binary=$build_dir/test_capture_live
    if [[ $(uname -s) != Linux || $sanitize -eq 1 || ! -x $test_binary ]]; then
        return 0
    fi
    printf '\nThe capture_live_loopback test skips without CAP_NET_RAW. To run it, grant the\n'
    printf 'non-sanitized test binary the capability yourself (rebuilds clear it):\n'
    printf "  sudo setcap cap_net_raw+p '%s'\n" "$test_binary"
    printf "  (cd '%s' && ctest -R '^capture_live_loopback\$' -V)\n" "$build_dir"
}

run_packaging() {
    local package_dir=${build_dir}-package package_generator
    package_generator=$(native_package_generator)
    printf '\n== Package (%s, tests disabled) ==\n' "$package_generator"
    cmake -S "$source_dir" -B "$package_dir" -G "$generator" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_C_COMPILER="$cc_path" \
        -DBUILD_TESTING=OFF \
        -DSNIFFIT_NG_ENABLE_SANITIZERS=OFF
    cmake --build "$package_dir" --parallel "$jobs"
    cpack --config "$package_dir/CPackConfig.cmake" -G "$package_generator"
    printf '\nPackage artifacts:\n'
    find "$package_dir/packages" -maxdepth 1 -type f \
        \( -name '*.rpm' -o -name '*.deb' -o -name '*.tar.gz' \) | sort
    printf 'For Debian 12 or Fedora packages built in containers: scripts/test-package-matrix.sh --help\n'
}

run_build() {
    local type_name compiler_name
    type_name=$(printf '%s' "$build_type" | tr '[:upper:]' '[:lower:]')
    compiler_name=$(basename "$cc_path")
    if [[ -z $build_dir ]]; then
        build_dir="$(default_build_root)/${platform_id}-${compiler_name}-${type_name}"
        if [[ $sanitize -eq 1 ]]; then
            build_dir="${build_dir}-asan"
        fi
    fi
    if [[ -z $jobs ]]; then
        jobs=$(cpu_count)
    fi

    printf '\n== Configure: %s, %s, %s, sanitizers %s ==\n' \
        "$build_type" "$compiler_name" "$generator" "$(on_off "$sanitize")"
    cmake -S "$source_dir" -B "$build_dir" -G "$generator" \
        -DCMAKE_BUILD_TYPE="$build_type" \
        -DCMAKE_C_COMPILER="$cc_path" \
        -DBUILD_TESTING="$(on_off "$run_tests")" \
        -DSNIFFIT_NG_ENABLE_SANITIZERS="$(on_off "$sanitize")"

    printf '\n== Build (%s jobs) ==\n' "$jobs"
    cmake --build "$build_dir" --parallel "$jobs"

    if [[ $run_tests -eq 1 ]]; then
        printf '\n== Test ==\n'
        (cd "$build_dir" && ctest --output-on-failure)
        print_loopback_hint
    fi
    if [[ $make_packages -eq 1 ]]; then
        run_packaging
    fi
    printf '\nBuild directory: %s\n' "$build_dir"
}

detect_platform
if [[ $mode == list ]]; then
    list_platforms
    exit 0
fi
prepare_platform_env
print_platform
check_prerequisites
print_summary
if [[ $required_missing_count -gt 0 ]]; then
    exit 1
fi
if [[ $mode == check ]]; then
    exit 0
fi
run_build
