#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat >&2 <<'EOF'
Usage:
  sign-rpm-package.sh --package RPM_PATH --key KEY_ID
  sign-rpm-package.sh --package RPM_PATH --verify-only
  sign-rpm-package.sh --check-only

Options:
  --package PATH    RPM package to sign or verify
  --key KEY_ID      GPG secret-key fingerprint or user ID
  --check-only      Verify local signing prerequisites and list secret keys
  --verify-only     Verify RPM signatures without signing
  --help            Show this help

Environment:
  SNIFFIT_NG_RPM_SIGNING_KEY  Default signing key if --key is omitted

The script never creates or imports keys. Signing requires rpm, rpmsign,
gpg and an existing secret key in the user's GPG keyring.
EOF
}

package_path=""
signing_key="${SNIFFIT_NG_RPM_SIGNING_KEY:-}"
mode="sign"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --package) [[ $# -ge 2 ]] || { printf 'Missing value for --package\n' >&2; exit 2; }; package_path=$2; shift 2 ;;
        --key) [[ $# -ge 2 ]] || { printf 'Missing value for --key\n' >&2; exit 2; }; signing_key=$2; shift 2 ;;
        --check-only) mode="check"; shift ;;
        --verify-only) mode="verify"; shift ;;
        --help|-h) usage; exit 0 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; usage; exit 2 ;;
    esac
done

check_prerequisites() {
    local missing=0
    for tool in rpm rpmsign gpg; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            printf 'Missing required tool: %s\n' "$tool" >&2
            missing=1
        fi
    done
    return "$missing"
}

validate_package() {
    [[ -n "$package_path" ]] || { printf 'RPM package is required\n' >&2; usage; exit 2; }
    [[ -f "$package_path" ]] || { printf 'RPM not found: %s\n' "$package_path" >&2; exit 2; }
    [[ "$package_path" == *.rpm ]] || { printf 'Package is not an RPM: %s\n' "$package_path" >&2; exit 2; }
}

if [[ "$mode" == "check" ]]; then
    if check_prerequisites; then
        printf 'Signing tools available:\n'
        gpg --list-secret-keys --keyid-format long
    fi
    exit 0
fi

validate_package
check_prerequisites || exit 3

if [[ "$mode" == "verify" ]]; then
    rpm --checksig "$package_path"
    exit 0
fi

[[ -n "$signing_key" ]] || {
    printf 'Signing key is required: use --key KEY_ID or SNIFFIT_NG_RPM_SIGNING_KEY\n' >&2
    exit 3
}
if ! gpg --list-secret-keys "$signing_key" >/dev/null 2>&1; then
    printf 'RPM signing secret key is unavailable: %s\n' "$signing_key" >&2
    exit 3
fi

printf 'Signing: %s\nKey: %s\n' "$package_path" "$signing_key"
read -r -p 'Proceed with local RPM signing? [y/N] ' answer
[[ "$answer" == y || "$answer" == Y ]] || { printf 'Signing cancelled; RPM remains unchanged\n'; exit 0; }

rpm --define "_gpg_name $signing_key" --addsign "$package_path"
rpm --checksig "$package_path"
printf 'Signed RPM: %s\n' "$package_path"
