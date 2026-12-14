#!/bin/sh
# First30 Firewall. This launcher never sources configuration or downloads code.
set +x
set +a
set -efu
umask 077
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH
unset CDPATH ENV BASH_ENV FIRST30_CLEAN
release='1.0.0'
# Updated by tools/release.py when the set of shipped paths changes.
release_files=96

die() { printf 'First30: %s\n' "$*" >&2; exit 1; }
usage_error() { printf 'First30: %s\n' "$*" >&2; exit 2; }
one_argument() { [ "$#" -eq 1 ] || usage_error "Use '$1' without additional arguments."; }

# Resolve the directory once. Leave the operator's working directory unchanged.
case "$0" in
    */*) launcher=$0 ;;
    *) launcher=./$0 ;;
esac
base=$(CDPATH= cd -P -- "${launcher%/*}" 2>/dev/null && pwd -P) || die 'Cannot locate the toolkit directory.'
[ ! -e "$base/.installing" ] || die 'This installation did not finish. Use a complete, verified copy.'

# Fixed system paths only. Do not accept a platform override from the caller.
identify() {
    kernel=$(uname -s) || die 'Cannot read the system type.'
    case "$kernel" in
        FreeBSD)
            pf=0; op=0
            if [ -f /etc/inc/pfsense-utils.inc ] && [ -f /etc/inc/config.inc ]; then pf=1; fi
            if [ -f /usr/local/opnsense/version/core ]; then op=1; fi
            case "$pf$op" in
                10) platform=pfsense; label=pfSense; entry=pf-start.sh; recovery=17; leave=0 ;;
                01) [ -f /usr/local/etc/inc/config.inc ] || die 'OPNsense marker found but its configuration library is missing.'
                    platform=opnsense; label=OPNsense; entry=first30-opnsense.sh; recovery=32; leave=Q ;;
                11) die 'Both pfSense and OPNsense markers found. Inspect the appliance from its console.' ;;
                *) die 'FreeBSD detected without a complete pfSense or OPNsense installation.' ;;
            esac
            interpreter=/bin/sh
            parent=/root
            ;;
        Linux)
            [ -x /bin/cli-shell-api ] && [ -d /config ] && [ -d /usr/libexec/vyos ] ||
                die 'Linux detected without the VyOS CLI, /config and /usr/libexec/vyos. Run on an installed VyOS appliance.'
            platform=vyos; label=VyOS; entry=vy-start.sh; recovery=16; leave=0
            interpreter=/bin/bash
            parent=/config/scripts
            ;;
        *) die 'Unsupported OS. Run on pfSense, OPNsense or VyOS. Help and verify also work off the appliance.' ;;
    esac
    adapter=$base/platforms/$platform
    destination=$parent/first30-firewall-$release
}

# No package manager is needed on the appliance. Hash over stdin so that paths
# containing spaces or special characters never appear in the digest output.
select_hasher() {
    if command -v sha256 >/dev/null 2>&1; then hasher=sha256
    elif command -v sha256sum >/dev/null 2>&1; then hasher=sha256sum
    else die 'Need sha256 or sha256sum for package verification.'
    fi
}
file_digest() {
    case "$hasher" in
        sha256) sha256 -q < "$1" ;;
        sha256sum) line=$(sha256sum < "$1") || return 1; printf '%s\n' "${line%% *}" ;;
    esac
}

# The index contains exactly two fields and safe, relative, space-free names.
# Check every path component before reading from or copying the package.
regular_member() {
    member_root=$1
    tail_name=$2
    while :; do
        component=${tail_name%%/*}
        member_root=$member_root/$component
        [ ! -L "$member_root" ] || return 1
        case "$tail_name" in
            */*) tail_name=${tail_name#*/} ;;
            *) [ -f "$member_root" ] && [ -r "$member_root" ]; return ;;
        esac
    done
}

check_package() {
    checked_root=$1
    copy_to=${2-}
    regular_member "$checked_root" SHA256SUMS || die 'Missing or linked SHA256SUMS. Get the complete package.'
    total=0
    indexed=' '
    while read -r expected member rest || [ -n "$expected$member$rest" ]; do
        [ -z "$rest" ] && [ "${#expected}" -eq 64 ] || die 'Malformed checksum index.'
        case "$expected" in *[!0123456789abcdef]*) die 'Malformed SHA-256 digest.' ;; esac
        case "$member" in
            ''|/*|*//*|*/|*[!A-Za-z0-9_./-]*|SHA256SUMS|.installing) die 'Invalid path in checksum index.' ;;
        esac
        case "/$member/" in */../*|*/./*|*/.git/*) die 'Unsafe path in checksum index.' ;; esac
        case "$indexed" in *" $member "*) die 'Duplicate path in checksum index.' ;; esac
        indexed="$indexed$member "
        regular_member "$checked_root" "$member" || die "Missing, linked or unreadable package file: $member"
        digest=$(file_digest "$checked_root/$member") || die "Cannot calculate SHA-256 for $member."
        [ "$digest" = "$expected" ] || die "SHA-256 mismatch: $member"
        if [ -n "$copy_to" ]; then
            case "$member" in */*) mkdir -p "$copy_to/${member%/*}" || die 'Cannot create installation directory.' ;; esac
            cp "$checked_root/$member" "$copy_to/$member" || die "Cannot install $member."
            case "$member" in
                first30.sh|platforms/pfsense/pf-start.sh|platforms/opnsense/first30-opnsense.sh|platforms/vyos/vy-start.sh)
                    chmod 0700 "$copy_to/$member" ;;
                *) chmod 0600 "$copy_to/$member" ;;
            esac
        fi
        total=$((total + 1))
    done < "$checked_root/SHA256SUMS"
    [ "$total" -eq "$release_files" ] || die "Expected $release_files files in the index, found $total."
    for required in first30.sh platforms/pfsense/pf-start.sh platforms/opnsense/first30-opnsense.sh platforms/vyos/vy-start.sh; do
        case "$indexed" in *" $required "*) ;; *) die "Missing launcher in index: $required" ;; esac
    done
    printf 'Verified %s files in %s\n' "$total" "$checked_root"
}

install_copy() {
    [ "$(id -u)" -eq 0 ] || die 'Install from a root shell, or use sudo on VyOS.'
    [ -d "$parent" ] && [ ! -L "$parent" ] || die "The installation parent $parent must be a real directory."
    [ ! -e "$destination" ] && [ ! -L "$destination" ] || die "Already exists: $destination. Existing installations are never replaced."
    select_hasher
    check_package "$base"
    # The destination is new, private and inert until both verifications pass.
    mkdir -m 0700 "$destination" || die 'Cannot create a fresh version directory.'
    : > "$destination/.installing"
    cp "$base/SHA256SUMS" "$destination/SHA256SUMS"
    chmod 0600 "$destination/SHA256SUMS"
    check_package "$base" "$destination"
    check_package "$destination"
    rm "$destination/.installing"
    printf 'Installed First30 Firewall %s for %s. No startup job was added.\n' "$release" "$label"
    prefix=''
    if [ "$platform" = vyos ]; then prefix='sudo '; fi
    printf 'Run  %ssh %s/first30.sh doctor\n     %ssh %s/first30.sh\n' "$prefix" "$destination" "$prefix" "$destination"
}

probe() {
    if [ "$1" "$2" ]; then state=OK; else state=MISSING; issues=$((issues + 1)); fi
    printf '  %-10s %s\n' "$state" "$2"
}

doctor() {
    issues=0
    printf 'First30 Firewall %s    %s (%s)\n' "$release" "$label" "$kernel"
    printf '  %-10s %s\n' 'MENU' "Opening audit 1    Recovery $recovery    Exit $leave"
    if [ "$(id -u)" -ne 0 ]; then printf '  %-10s %s\n' INFO 'Use UID 0 for the appliance menu.'; fi
    probe -x "$interpreter"
    case "$platform" in
        pfsense)
            probe -x /usr/local/bin/php
            probe -f /usr/local/etc/php.ini
            probe -x /usr/bin/lockf
            probe -f /conf/config.xml
            ;;
        opnsense)
            probe -x /usr/local/bin/php
            probe -f /conf/config.xml
            ;;
        vyos)
            probe -x /usr/bin/python3
            probe -f /config/config.boot
            ;;
    esac
    select_hasher
    check_package "$base"
    [ "$issues" -eq 0 ] || die "Missing $issues prerequisite(s). Check the installation guide."
    printf 'Local checks passed. Native feature checks and VM testing are separate.\n'
}

help_text() {
    printf 'First30 Firewall %s\n' "$release"
    cat <<'HELP'

  sh first30.sh                  Open the detected appliance menu
  sh first30.sh detect           Print pfsense, opnsense or vyos
  sh first30.sh verify           Check the full package, including offline
  sh first30.sh doctor           Check local prerequisites and package
  sh first30.sh install          Copy to a fresh, private version directory
  sh first30.sh audit            Opening audit, or recon on OPNsense
  sh first30.sh native help      Show detected toolkit command help
  sh first30.sh COMMAND [ARGS]   Run a native command with its original flags
  sh first30.sh native COMMAND   Use a native command with a reserved name
  sh first30.sh version          Show the unified release

  Appliance     Opening      Recovery    Exit
  pfSense          1            17         0
  OPNsense         1            32         Q
  VyOS             1            16         0

Run from a root shell on FreeBSD. Prefix with sudo on installed VyOS.
OPNsense menu 1 also makes a backup. Its direct commands can act immediately.
See README.md and docs/OPERATIONS.md before applying changes.
HELP
}

case "${1-}" in
    help|-h|--help) one_argument "$@"; help_text; exit 0 ;;
    version|--version) one_argument "$@"; printf 'First30 Firewall %s\n' "$release"; exit 0 ;;
    verify) one_argument "$@"; select_hasher; check_package "$base"; exit 0 ;;
esac
identify
case "${1-}" in
    detect) one_argument "$@"; printf '%s\n' "$platform"; exit 0 ;;
    doctor) one_argument "$@"; doctor; exit 0 ;;
    install) one_argument "$@"; install_copy; exit 0 ;;
    native) shift; [ "$#" -gt 0 ] && [ -n "$1" ] || usage_error 'Supply a native command, for example native help.' ;;
    audit)
        if [ "$platform" = opnsense ]; then
            one_argument "$@"
            set -- recon
        fi
        ;;
    '') [ "$#" -eq 0 ] || usage_error 'Empty command.'; set -- menu ;;
esac

if [ "$1" = menu ]; then
    one_argument "$@"
    [ -t 0 ] && [ -t 1 ] || die 'The menu needs an interactive terminal. For redirected output specify a command such as audit.'
    [ "$(id -u)" -eq 0 ] || die 'Use a root shell on pfSense or OPNsense, or sudo sh first30.sh on VyOS.'
    printf '\nFirst30 Firewall %s  |  %s  |  Recovery %s  |  Exit %s\n' "$release" "$label" "$recovery" "$leave"
fi
regular_member "$base" "platforms/$platform/$entry" || die "Missing or linked $label entry point. Run verify."
[ -x "$interpreter" ] || die "Missing $interpreter. Run doctor."
# Preserve the terminal, arguments, exit status and process signals. In particular,
# never pipe a menu, pre-fill confirmations or intercept native JSON output.
exec "$interpreter" "$adapter/$entry" "$@"
