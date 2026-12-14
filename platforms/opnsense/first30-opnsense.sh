#!/bin/sh
# first30-opnsense.sh — OPNsense/FreeBSD port of first30-pfsense.sh 1.0.0.
# Port version 1.2.0. Original menu numbers, command names and hunt order retained.
# Choices 30 and 31 preview local users and individual authorized key entries.
# Existing sessions stay open. Backups and per-change access logs go to VAULT.
# Run: sh first30-opnsense.sh help ; sh first30-opnsense.sh preflight
# Default VAULT=/root/bk-opnsense; use a fresh vault, not a pfSense baseline.
# Self-contained: the OPNsense PHP adapter is embedded. Native PHP/helpers are used
# for persistent changes, as requested. No packages/repositories are installed.
# Config libraries live in /usr/local/etc/inc; OPNsense Config locking/write_config,
# plugins_services/service_status and native user/group methods replace pfSense APIs.
# Blocks/tripwires use supported legacy floating rules with no interface selector,
# non-empty Quick/Log flags, UUIDs and native rule-label hashes. Existing business
# rules, NAT and current MVC models are preserved by ordinary block/unblock.
# Firewall snapshots include legacy filter/NAT/aliases plus OPNsense/Firewall.
# Readiness is checked against native API availability, not an untested version claim.
# GUI-only users, comma-separated group members/privileges and OPNsense password
# storage are handled explicitly. Built-in/system/UID-0/current-login accounts are
# protected. User deletion retains the home root-only; no bulk account sync is run.
# Password rotation is coordinated through System > Access > Users. Native OS
# password placeholders may be normal under OPNsense integrated authentication.
# Component logs/latest.log links, lighttpd, MVC files, configd actions and syshook
# files (including extensionless hooks) are part of this port's review workflow.
# ssh remains a reversible RUNTIME change; native reconfiguration can overwrite it.
# No automatic global state flush, reboot, mass restart or password change occurs.
# block/unblock are explicit modifying commands, not --apply-style previews.
# Native reloads and selected service operations may still interrupt traffic.
# Preserve console recovery, keep other config writers idle, verify new logins and
# scored client traffic. HA needs a topology-specific procedure and is guarded.
# Linux auditctl immutability/systemd confinement remain assessments only.
# This is not an OPNsense integration certification. See the bundled VM smoke test.
# Upstream API reference: opnsense/core commit 906d6da2c70c6dc59660fba52ac00fb5a7036ef5.
# Access API review: opnsense/core 218c59f0984fc8adeffa9ed6ba746ea4c5360700.
# Original pfSense artifact SHA256: 61e8924871b6d49797ae08430f9958ed1a04562a0033931d1548fb4138ad04ac

if [ -z "${FIRST30_CLEAN:-}" ] && [ -f "$0" ] && [ -x /usr/bin/env ]; then
    exec /usr/bin/env -i FIRST30_CLEAN=1 PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin \
        HOME="${HOME:-/root}" TERM="${TERM:-dumb}" PAGER=cat \
        VAULT="${VAULT:-/root/bk-opnsense}" MAXMB="${MAXMB:-500}" OURNETS="${OURNETS:-}" \
        LEARN="${LEARN:-}" SUDO_USER="${SUDO_USER:-}" \
        SSH_CLIENT="${SSH_CLIENT:-}" SSH_CONNECTION="${SSH_CONNECTION:-}" \
        /bin/sh "$0" "$@"
fi
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH
unset LD_PRELOAD LD_LIBRARY_PATH LD_32_PRELOAD LD_32_LIBRARY_PATH ENV BASH_ENV
LC_ALL=C; export LC_ALL
umask 077
VAULT=${VAULT:-/root/bk-opnsense}
MAXMB=${MAXMB:-500}
OURNETS=${OURNETS:-}; LEARN=${LEARN:-}
HOST=$(hostname 2>/dev/null | tr -d '\r\n' | tr -c 'A-Za-z0-9_.-' '_')
TS=$(date -u +%Y%m%d-%H%M%S)-$$
BASE="$VAULT/baseline_$HOST.txt"; NOTES="$VAULT/notes.txt"
REMIND="$VAULT/reminders.txt"; PROTECT="$VAULT/protect.txt"
DECOYS="$VAULT/decoys.txt"; HUNDO="$VAULT/harden_undo.txt"
QUIET_UNDO="$VAULT/quiet_undo.txt"
SPAM_PROGS='wall write'
SCRIPT=''; [ -f "$0" ] && SCRIPT=$(realpath "$0" 2>/dev/null)
BAIT=''; BAITUSER=''; FACTS=''; PTAB=''; PKGLIST=''
FOUND=''; NFOUND=0; CUR=''; TOTALKB=0
AD_DC=''; AD_URI=''; AD_TLS=''; AD_BASE=''; AD_BIND=''; AD_PWF=''; AD_FAILS=0
JOBS_RE='curl |fetch |wget |base64 +(-d|--decode)|python[0-9.]* +-c|perl +-e|/dev/tcp/|/dev/udp/|nc +-e|ncat +-e|socat |mkfifo|openssl +s_client|bash +-i|sh +-i|\| *(ba)?sh( |$)'
TAGMAP='PASSWD=account|PASSWORD=password fingerprint|UID0=root-level account|NOPASSWORD=no-password account|GROUP=admin group|SUDO=sudo rule|KEYS=SSH key file|CRON=cron job|AUTOSTART=autostart script|BOOTSCRIPT=boot script|ENABLED=starts at boot|LISTEN=open port|SUID=SUID program|PRELOAD=runtime loader|PAM=PAM line|PROFILE=shell startup file|HOSTS=hosts file|SSHCONF=SSH config file|SSHD=SSH setting|MODULE=kernel module|LOCKED=file flags|RUNNING=running service|FW=firewall rule|FWNAT=NAT rule|FWSTATE=PF status|PKG=package|PKGDB=package database|CONFIG=configuration section|NET=network setting|SWITCH=kernel setting|AUDITCFG=audit configuration|PAMMOD=PAM module'

# --- Workflow retained from the supplied script; platform-specific helpers follow.
say() { printf '%s\n' "$*"; }

have() { command -v "$1" >/dev/null 2>&1; }

now_utc() { date -u '+%Y-%m-%d %H:%M UTC'; }

sanitize() { sed 's/[^[:print:][:blank:]]/?/g'; }

autonote() {
    [ -d "$VAULT" ] || return 0
    printf '%s  %s  first30: %s\n' "$(now_utc)" "$HOST" "$*" >> "$NOTES"
    chmod 600 "$NOTES" 2>/dev/null
}

sec() {
    CUR=$2
    say ""
    say "== $2"
    [ -n "$LEARN" ] && learn "$1"
}

flag() {
    case "$FOUND" in *"|$CUR|"*) return 0 ;; esac
    FOUND="$FOUND|$CUR|"
    NFOUND=$((NFOUND + 1))
}

ok() { say "  ok: $*"; }

nxt() { say "  Next: $*"; }

show_diff() {   # $1 = NEW or GONE, $2 = snapshot lines
    printf '%s\n' "$2" | awk -v kind="$1" -v map="$TAGMAP" '
        BEGIN { n = split(map, m, "|"); for (i = 1; i <= n; i++) { j = index(m[i], "="); t[substr(m[i], 1, j - 1)] = substr(m[i], j + 1) } }
        NF { tag = $1; rest = substr($0, length($1) + 2); name = (tag in t) ? t[tag] : tag
             printf "  %-4s %-21s %s\n", kind, name, rest }'
}

count_by_tag() {   # one line like: open port 2, package 5
    printf '%s\n' "$1" | awk -v map="$TAGMAP" '
        BEGIN { n = split(map, m, "|"); for (i = 1; i <= n; i++) { j = index(m[i], "="); t[substr(m[i], 1, j - 1)] = substr(m[i], j + 1) } }
        NF { c[$1]++ }
        END { s = ""; for (k in c) s = s (s == "" ? "" : ", ") ((k in t) ? t[k] : k) " " c[k]; print s }'
}

outside_nets() {   # is $1 outside OURNETS? (no OURNETS set: never)
    [ -n "$OURNETS" ] || return 1
    case "$1" in *:*|'') return 1 ;; esac
    for on in $OURNETS; do in_net "$1" "$on" && return 1; done
    return 0
}

outbound() {   # connections this box opened to somewhere else: PEER PORT PROGRAM PID LOCAL_PORT STATE
    conns | while read -r st ip port lport pid prog; do
        case " $LPORTS " in *" $lport "*) continue ;; esac   # an answer from one of our own services
        case "$ip" in 127.*|::1|'') continue ;; esac
        printf '%s %s %s %s %s %s\n' "$ip" "$port" "$prog" "$pid" "$lport" "$st"
    done
}

c2_rows() {
    bl=$(blocked_list | tr '\n' ' ')
    outbound | awk '{print $1, $2, $3, $4, $6}' | sort | uniq -c | while read -r cnt ip port prog pid st; do
        why=''
        for b in $bl; do in_net "$ip" "$b" && why="$why blocked-address"; done
        outside_nets "$ip" && why="$why outside-our-networks"
        case "$st" in SYN*) why="$why still-trying-to-connect" ;; esac
        exe=''
        acct='?'
        if [ "$pid" != - ]; then
            exe=$(proc_path "$pid" 2>/dev/null)
            acct=$(ps -o user= -p "$pid" 2>/dev/null | tr -d ' ')
            case "$exe" in
                *' (deleted)') why="$why program-deleted" ;;
                /tmp/*|/var/tmp/*|/dev/shm/*|*/.*) why="$why hidden-or-temp-path" ;;
            esac
            if [ -n "$exe" ]; then
                from_package "${exe% (deleted)}"
                [ $? = 1 ] && why="$why not-from-a-package"
            fi
        fi
        to="$ip:$port"
        [ "$cnt" -gt 1 ] && to="$to (x$cnt)"
        printf '  %-16s %-7s %-10s %-22s %s\n' "$prog" "$pid" "$acct" "$to" "${why:- -}"
        [ -n "$exe" ] && printf '  %-16s   program: %s\n' '' "$exe"
    done
}

chk_c2() {
    sec c2 "Connections out of this box right now (T1071; for a 30-second watch: sh first30-opnsense.sh c2)"
    LPORTS=$(listen_ports)
    co=$(c2_rows)
    if [ -z "$co" ]; then ok "no connections out of this box right now"; return 0; fi
    printf '  %-16s %-7s %-10s %-22s %s\n' PROGRAM PID ACCOUNT 'TO ADDRESS:PORT' 'MARKED BECAUSE'
    say "$co"
    if printf '%s\n' "$co" | grep -q -E 'outside-our-networks|blocked-address|program-deleted|hidden-or-temp-path|not-from-a-package'; then
        flag
        nxt "write down the program, address and time. Save the program (evidence), then: sh first30-opnsense.sh block <address>"
    fi
}

every_check() {
    [ -n "$PTAB" ] || proc_table
    chk_decoy
    chk_trap
    chk_clock
    chk_ips
    chk_rat
    chk_c2
    chk_udp
    chk_exe
    chk_procs
    chk_mem
    chk_svc
    chk_kthread
    chk_shells
    chk_spam
    chk_sniff
    chk_preload
    chk_pam
    chk_pam2
    chk_pkg
    chk_sudo
    chk_polkit
    chk_accounts
    chk_passhash
    chk_shares
    chk_keys
    chk_sshd
    chk_sshmatch
    chk_logins
    chk_domain
    chk_trip
    chk_jobs
    chk_init
    chk_hooks
    chk_shellinit
    chk_tamper
    chk_web
    chk_temp
    chk_rootkit
    chk_logs
    chk_mac
    chk_ci
    chk_k8s
    chk_k8s2
    chk_db
    chk_ransom
    chk_bait
    chk_bugs
    audit_check
    decoy_rearm
}

summary() {
    say ""
    say "======================================================================"
    if [ "$NFOUND" -eq 0 ]; then
        say "SUMMARY: nothing to look at."
    else
        say "SUMMARY: $NFOUND things to look at (top first):"
        printf '%s\n' "$FOUND" | tr '|' '\n' | sed '/^$/d' | sed 's/^/  - /'
        say "For each one: write down the time and what you see (sh first30-opnsense.sh note \"...\"), tell your lead,"
        say "and save evidence before you delete anything (sh first30-opnsense.sh evidence <file>)."
    fi
}

hunt_body() {
    say "Hunt on $HOST at $(date '+%H:%M') ($(now_utc))"
    say "Baseline seal: $(seal "$BASE")   <- must match your paper. If not, someone edited the baseline: tell your lead."
    if [ ! -f "$VAULT/.stamp_$HOST" ]; then
        prevt="the start of the game ($(date -r "$(stat -f %m "$PREV_SNAP")" '+%H:%M'))"
        say "First hunt: comparing with the start-of-game snapshot."
    else
        prevt="your last hunt ($(date -r "$(stat -f %m "$PREV_SNAP")" '+%H:%M'))"
        say "Last hunt: $(date -r "$(stat -f %m "$PREV_SNAP")" '+%H:%M'), its seal $(seal "$PREV_SNAP") (should match what you posted)"
    fi
    stold="$VAULT/.stamp_$HOST"
    [ -f "$stold" ] || stold=$PREV_SNAP
    stnew="$VAULT/.stamp_new.$$"
    touch "$stnew"
    proc_table || return 1
    chk_self
    snapshot > "$NOW_SNAP" 2> "$NOW_SNAP.err" || { say "Snapshot failed; baseline unchanged. Inspect $NOW_SNAP.err"; return 1; }
    chmod 600 "$NOW_SNAP"
    : > "$DETAILS"

    # ---- part 1: the last 30 minutes
    sec last "1. What changed since $prevt"
    new=$(awk 'NR == FNR {s[$0] = 1; next} !/^# / && !($0 in s) && !d[$0]++' "$PREV_SNAP" "$NOW_SNAP")
    gone=$(awk 'NR == FNR {s[$0] = 1; next} !/^# / && !($0 in s) && !d[$0]++' "$NOW_SNAP" "$PREV_SNAP")
    if [ -z "$new$gone" ]; then
        ok "nothing in the inventory changed"
    else
        nl=$(printf '%s\n' "$new" | grep -c .)
        gl=$(printf '%s\n' "$gone" | grep -c .)
        { [ -n "$new" ] && show_diff NEW "$new"; [ -n "$gone" ] && show_diff GONE "$gone"; } > "$DETAILS.part1"
        head -40 "$DETAILS.part1"
        [ $((nl + gl)) -gt 40 ] && say "  ... $((nl + gl - 40)) more lines in $DETAILS"
        { say "== changed since $prevt"; cat "$DETAILS.part1"; } >> "$DETAILS"
        rm -f "$DETAILS.part1"
        flag
    fi
    [ -n "$LEARN" ] && learn files
    cf=$(changed_files "$stold")
    if [ -n "$cf" ]; then
        cc=$(printf '%s\n' "$cf" | grep -c .)
        say "  Files changed since then ($cc; time, account, file):"
        printf '%s\n' "$cf" | tail -40 | sed 's/^/    /'
        [ "$cc" -gt 40 ] && say "    ... the $((cc - 40)) older ones are in $DETAILS"
        find / -maxdepth 0 -cnewer "$stold" >/dev/null 2>&1 ||
            say "    (this box's find has no change-time search, so this list uses the modified time, which touch can fake)"
        { say "== files changed since $prevt"; printf '%s\n' "$cf"; } >> "$DETAILS"
    else
        say "  No files changed in the watched folders since then."
    fi
    ns=$(cat "$VAULT/.notes_seen_$HOST" 2>/dev/null)
    case "$ns" in ''|*[!0-9]*) ns=0 ;; esac
    nt=0
    [ -f "$NOTES" ] && nt=$(wc -l < "$NOTES" | tr -d ' ')
    if [ "$nt" -gt "$ns" ]; then
        say "  Team notes since then (the changes your team made):"
        tail -n "+$((ns + 1))" "$NOTES" | sed 's/^/    /'
    else
        say "  No team notes since then. Changed something? Write it down: sh first30-opnsense.sh note \"what you did\""
    fi
    say "$nt" > "$VAULT/.notes_seen_$HOST"
    [ -n "$new$gone$cf" ] && nxt "changes absent from notes need attribution; normal daemons, package updates, or unrecorded team work can also cause them. Start there."

    # ---- part 2: since the baseline, as counts
    sec base "2. Changed since the baseline ($(date -r "$(stat -f %m "$BASE")" '+%H:%M'))"
    bnew=$(awk 'NR == FNR {s[$0] = 1; next} !/^# / && !($0 in s) && !d[$0]++' "$BASE" "$NOW_SNAP")
    bgone=$(awk 'NR == FNR {s[$0] = 1; next} !/^# / && !($0 in s) && !d[$0]++' "$NOW_SNAP" "$BASE")
    if [ -z "$bnew$bgone" ]; then
        ok "the box matches the baseline"
    else
        [ -n "$bnew" ] && say "  new:  $(count_by_tag "$bnew")"
        [ -n "$bgone" ] && say "  gone: $(count_by_tag "$bgone")"
        say "  The full list is in $DETAILS. Part 1 shows the newest of these."
        { say "== changed since the baseline"
          [ -n "$bnew" ] && show_diff NEW "$bnew"
          [ -n "$bgone" ] && show_diff GONE "$bgone"; } >> "$DETAILS"
    fi

    # ---- part 3: checks that run every time
    say ""
    say "== 3. Checks that run every time (they do not trust the baseline)"
    every_check
    summary
    say "Saved: $report"
    say "This hunt's seal: $(seal "$NOW_SNAP")   <- post it in your team channel with the time."
    nh=$(date -v+30M '+%H:%M' 2>/dev/null) && say "Next hunt: about $nh."
    mv "$stnew" "$VAULT/.stamp_$HOST"
}

blocked_list() { [ -f "$VAULT/blocked.txt" ] && awk '{print $1}' "$VAULT/blocked.txt" | sort -u; }

why() { say "  Why: $*"; }

byhand() { say "  By hand: $*"; }

yes_ask() {
    ask "$1 Type yes to go ahead (anything else skips):"
    [ "$ANS" = yes ]
}

tcp_ok() {   # tcp_ok host port
    if have timeout && have bash; then
        timeout 3 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$1" "$2" >/dev/null 2>&1 && return 0
        return 1
    fi
    if have timeout && have python3; then
        timeout 4 python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 3)' "$1" "$2" >/dev/null 2>&1 && return 0
        return 1
    fi
    if have nc; then
        if have timeout; then timeout 4 nc -z -w 3 "$1" "$2" >/dev/null 2>&1 && return 0
        else nc -z -w 3 "$1" "$2" >/dev/null 2>&1 && return 0; fi
        return 1
    fi
    return 2
}

resolve4() {
    r4=$( { getent ahostsv4 "$1" 2>/dev/null || getent hosts "$1" 2>/dev/null; } | awk '{print $1}')
    if [ -z "$r4" ] && have nslookup; then
        r4=$(nslookup "$1" 2>/dev/null | awk '/^Name:/ {n = 1; next} n && /^Address/ {print $NF}')
    fi
    if [ -z "$r4" ] && have host; then r4=$(host "$1" 2>/dev/null | awk '/has address/ {print $NF}'); fi
    printf '%s\n' "$r4" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u | head -5
}

dns_srv() {
    if have dig; then dig +short -t SRV "$1" 2>/dev/null | awk 'NF >= 4 {print $4, $3}'
    elif have host; then host -t SRV "$1" 2>/dev/null | awk '/has SRV record/ {print $NF, $(NF - 1)}'
    elif have nslookup; then nslookup -type=SRV "$1" 2>/dev/null | awk '/service =/ {print $NF, $(NF - 1)}'
    fi | sed 's/\. / /; s/\.$//' | sort -u | head -5
}

ymdhms_epoch() {
    printf '%s\n' "$1" | awk '{
        y = substr($0, 1, 4) + 0; m = substr($0, 5, 2) + 0; d = substr($0, 7, 2) + 0
        H = substr($0, 9, 2) + 0; M = substr($0, 11, 2) + 0; S = substr($0, 13, 2) + 0
        if (m <= 2) { y -= 1; m += 12 }
        era = int(y / 400); yoe = y - era * 400
        doy = int((153 * (m - 3) + 2) / 5) + d - 1
        doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy
        printf "%d\n", (era * 146097 + doe - 719468) * 86400 + H * 3600 + M * 60 + S }'
}

vcmp() {
    awk -v a="$1" -v b="$2" 'BEGIN {
        gsub(/[^0-9]+/, " ", a); gsub(/[^0-9]+/, " ", b)
        na = split(a, x, " "); nb = split(b, y, " "); n = (na > nb) ? na : nb
        for (i = 1; i <= n; i++) { p = x[i] + 0; q = y[i] + 0
            if (p < q) { print -1; exit } if (p > q) { print 1; exit } }
        print 0 }'
}

vin() {   # vin VERSION LOW HIGH: is LOW <= VERSION <= HIGH?
    [ "$(vcmp "$1" "$2")" != -1 ] && [ "$(vcmp "$1" "$3")" != 1 ]
}

remind() {   # remind "text"
    [ -d "$VAULT" ] || return 0
    awk -v t="$*" 'substr($0, 9) == t {f = 1} END {exit !f}' "$REMIND" 2>/dev/null && return 0
    printf '%s | %s\n' "$(date '+%H:%M')" "$*" >> "$REMIND"
    chmod 600 "$REMIND" 2>/dev/null
}

do_reminders() {
    need_root
    say "== Reminders (things not done yet)"
    if [ -s "$VAULT/.ontrack" ]; then say "  Before your last SOS you were: $(cat "$VAULT/.ontrack")"; fi
    if [ ! -s "$REMIND" ]; then
        say "  None. The script adds one when you change a password (PCR), kick someone, or find an incident."
    else
        awk '{printf "  %d. %s\n", NR, $0}' "$REMIND"
    fi
    [ -t 0 ] || return 0
    ask "Type the numbers that are done (like 1 3), C to clear the SOS note, or press Enter to keep everything:"
    case "$ANS" in
        ''|' ') return 0 ;;
        [Cc]) rm -f "$VAULT/.ontrack"; say "  Cleared."; return 0 ;;
    esac
    rd_keep="$REMIND.keep.$$"
    awk -v done=" $ANS " 'index(done, " " NR " ") {print > "/dev/stderr"; next} {print}' "$REMIND" > "$rd_keep" 2>> "$VAULT/reminders_done.txt"
    mv "$rd_keep" "$REMIND"
    chmod 600 "$REMIND" "$VAULT/reminders_done.txt" 2>/dev/null
    say "  Marked done. $(reminders_count) left."
}

protected_list() { [ -s "$PROTECT" ] && awk '{print $1}' "$PROTECT" | sort -u; }

is_protected() {   # is_protected ADDRESS_OR_NET -> 0 if it touches a protected address
    for pp in $(protected_list); do
        in_net "${pp%/*}" "$1" && return 0
        in_net "${1%/*}" "$pp" && return 0
    done
    return 1
}

do_protect() {
    need_root
    if [ "$#" -eq 0 ]; then
        say "== Protected addresses (block and kick will never touch these)"
        if [ -s "$PROTECT" ]; then sed 's/^/  /' "$PROTECT"; else
            say "  None yet. Add the scoring engine and the Black Team box from the packet:"
            say "  sh first30-opnsense.sh protect <address> [<address> ...]   (example address only: 192.168.1.3)"
        fi
        why "a block that hits the scoring engine costs every service check (check your event rules), and"
        say "        touching the Black Team box can lock you out of your own environment."
        return 0
    fi
    for pa in "$@"; do
        valid_ip "$pa" || { say "  skipped $pa: not an IP address or network"; continue; }
        grep -q "^$pa " "$PROTECT" 2>/dev/null && { say "  $pa is already protected"; continue; }
        printf '%s added %s\n' "$pa" "$(now_utc)" >> "$PROTECT"
        say "  protected: $pa"
    done
    chmod 600 "$PROTECT"
    autonote "protected from blocks: $*"
}

facts_done() {   # remove the facts file again if nothing was recorded in it
    [ -n "$FACTS" ] && [ -f "$FACTS" ] && [ "$(grep -c . "$FACTS")" -le 6 ] && rm -f "$FACTS" && FACTS=''
    return 0
}

fact() {   # fact "text": one line in the current incident facts file
    [ -n "$FACTS" ] || return 0
    printf '%s  %s\n' "$(date '+%H:%M:%S')" "$*" >> "$FACTS"
}

facts_start() {   # facts_start "what this is about" -> $FACTS is the file
    mkdir -p "$VAULT/incidents" && chmod 700 "$VAULT/incidents"
    FACTS="$VAULT/incidents/facts_${HOST}_$(date +%m%d-%H%M%S).txt"
    {
        say "INCIDENT FACTS (not a report: your team writes the report in its own words)"
        say "box        : $HOST   $(ip_all | tr '\n' ' ')"
        say "OS         : $(os_name)"
        say "about      : $*"
        say "started    : $(date '+%Y-%m-%d %H:%M:%S %Z')  ($(now_utc))"
        say "----- what happened, in order (times are this box's clock) -----"
    } > "$FACTS"
    chmod 600 "$FACTS"
}

do_why() {
    if [ -z "$*" ]; then
        if [ -t 0 ]; then
            ask "Paste or type the exact error message, then press Enter:"
            set -- "$ANS"
        else
            say "Usage: sh first30-opnsense.sh why \"the exact error message\""; return 1
        fi
    fi
    say "== What this error means"
    say "  You saw: $(printf '%s' "$*" | cut -c1-200)"
    decode_error "$*"
    say "  Tip: the exact words matter. \"timed out\" and \"refused\" point to different fixes."
}

ad_q() {   # ldapsearch with the saved login: ad_q BASE FILTER [attrs...] (extra flags in AD_X)
    ad_qb=$1; ad_qf=$2; shift 2
    # shellcheck disable=SC2086
    tmo ldapsearch -LLL -o ldif-wrap=no -o nettimeout=8 $AD_TLS -H "$AD_URI" -D "$AD_BIND" -y "$AD_PWF" $AD_X -b "$ad_qb" "$ad_qf" "$@"
}

ad_mod() {   # ldapmodify with the saved login; the LDIF comes on stdin
    # shellcheck disable=SC2086
    tmo ldapmodify -c -o nettimeout=8 $AD_TLS -H "$AD_URI" -D "$AD_BIND" -y "$AD_PWF" $AD_X 2>&1
}

ad_records() {   # LDIF on stdin -> "name<TAB>dn<TAB>parent<TAB>changed<TAB>created<TAB>uac" lines
    awk -v RS= '{ dn = ""; sam = "?"; par = ""; ch = ""; cr = ""; uac = ""
        n = split($0, L, "\n")
        for (i = 1; i <= n; i++) {
            if (L[i] ~ /^dn:: /) dn = "B64:" substr(L[i], 6)
            else if (L[i] ~ /^dn: /) dn = substr(L[i], 5)
            else if (L[i] ~ /^sAMAccountName: /) sam = substr(L[i], 17)
            else if (L[i] ~ /^lastKnownParent: /) par = substr(L[i], 18)
            else if (L[i] ~ /^whenChanged: /) ch = substr(L[i], 14, 4) "-" substr(L[i], 18, 2) "-" substr(L[i], 20, 2) " " substr(L[i], 22, 2) ":" substr(L[i], 24, 2)
            else if (L[i] ~ /^whenCreated: /) cr = substr(L[i], 14, 4) "-" substr(L[i], 18, 2) "-" substr(L[i], 20, 2) " " substr(L[i], 22, 2) ":" substr(L[i], 24, 2)
            else if (L[i] ~ /^userAccountControl: /) uac = substr(L[i], 21)
        }
        if (par == "") par = "-"; if (ch == "") ch = "-"; if (cr == "") cr = "-"; if (uac == "") uac = "-"
        if (dn != "") printf "%s\t%s\t%s\t%s\t%s\t%s\n", sam, dn, par, ch, cr, uac }'
}

ad_dn() {   # turn a "B64:..." dn back into text
    case "$1" in B64:*) printf '%s' "${1#B64:}" | base64 -d 2>/dev/null ;; *) printf '%s' "$1" ;; esac
}

ad_pick() {   # ad_pick FILE "what to do": shows the numbered list, sets $AD_SEL to the picked lines
    AD_SEL=''
    [ -s "$1" ] || { say "  None found."; return 1; }
    awk -F'\t' '{printf "  %2d. %-22s changed %s  created %s  %s\n", NR, $1, $4, $5, ($3 != "-" ? "(was in " $3 ")" : "")}' "$1"
    say "  Anything created TODAY or that your team does not know is probably red team's: leave it out."
    ask "Type the numbers to $2 (like 1 3 4), all for every one, or Enter for none:"
    case "$ANS" in
        '') return 1 ;;
        all) AD_SEL=$(cat "$1") ;;
        *) AD_SEL=$(awk -v p=" $ANS " 'index(p, " " NR " ")' "$1") ;;
    esac
    [ -n "$AD_SEL" ] || { say "  Nothing picked."; return 1; }
    say "  Picked: $(printf '%s\n' "$AD_SEL" | cut -f1 | tr '\n' ' ')"
}

ad_note_result() {   # summarize ldapmodify output: $1 = what, $2 = output
    ad_ok=$(printf '%s\n' "$2" | grep -c '^modifying entry')
    ad_err=$(printf '%s\n' "$2" | grep -E '^ldap_modify|additional info' | head -6)
    say "  Sent $ad_ok change(s)."
    if [ -n "$ad_err" ]; then
        say "  Errors (look them up with: sh first30-opnsense.sh why \"<error>\"):"
        say "$ad_err" | sed 's/^/    /'
    else
        say "  No errors."
    fi
}

ad_login() {
    if ! have ldapsearch || ! have ldapmodify; then
        say "  This box has no ldapsearch/ldapmodify. Install them from the box's repos, or use another management host:"
        say "    Use a separate event-approved management host with OpenLDAP clients. No packages are installed by this script."
        return 1
    fi
    domain_detect
    ad_def=$(domain_dcs 2>/dev/null | head -1)
    ask "Domain controller address${ad_def:+ [Enter = $ad_def]} (example only: 192.168.1.10):"
    AD_DC=${ANS:-$ad_def}
    valid_ip "$AD_DC" || [ -n "$(resolve4 "$AD_DC")" ] || { say "  Not an address I can reach: $AD_DC"; return 1; }
    ask "Domain name${DOM:+ [Enter = $DOM]} (example only: corp.example):"
    ad_dom=${ANS:-$DOM}
    [ -n "$ad_dom" ] || { say "  A domain name is needed."; return 1; }
    ask "Admin account [Enter = Administrator]:"
    AD_BIND="${ANS:-Administrator}@$ad_dom"
    AD_TLS=''
    if tcp_ok "$AD_DC" 636; then AD_URI="ldaps://$AD_DC"
    elif tcp_ok "$AD_DC" 389; then
        say "  Port 636 (LDAPS) is closed on the DC. Trying StartTLS on 389 (needs a certificate on the DC)."
        AD_URI="ldap://$AD_DC"; AD_TLS='-ZZ'
    else
        say "  Ports 636 and 389 are both closed or filtered on $AD_DC. Check the DC's firewall, or use another box."
        return 1
    fi
    AD_PWF="$VAULT/.adpw.$$"
    AD_BASE=''
    while [ -z "$AD_BASE" ]; do
        read_secret "Password for $AD_BIND (not shown, not saved):"
        [ -n "$SECRET" ] || { say "  No password typed."; return 1; }
        ( umask 077; printf '%s' "$SECRET" > "$AD_PWF" )
        SECRET=''
        AD_X='-s base'
        ad_t=$(ad_q '' '(objectClass=*)' defaultNamingContext 2>&1)
        AD_X=''
        AD_BASE=$(printf '%s\n' "$ad_t" | sed -n 's/^defaultNamingContext: //p')
        [ -n "$AD_BASE" ] && break
        AD_FAILS=$((AD_FAILS + 1))
        rm -f "$AD_PWF"
        say "  The login failed: $(printf '%s' "$ad_t" | grep -v '^$' | tail -2 | tr '\n' ' ')"
        decode_error "$ad_t" | head -4
        if [ "$AD_FAILS" -ge 2 ]; then
            say "  That is 2 failed tries. STOP here so the account does not lock. Check the password with your team."
            return 1
        fi
        say "  One more try is allowed."
    done
    say "  Logged in to $AD_DC as $AD_BIND over $AD_URI. Domain: $AD_BASE"
    autonote "AD rescue: logged in to $AD_DC as $AD_BIND (LDAP)"
    return 0
}

ad_new_password() {   # asks twice; puts the AD-encoded password in $AD_NPB64
    AD_NPB64=''
    read_secret "New password for the picked users (not shown, not saved anywhere):"
    ad_p1=$SECRET
    read_secret "Type it again:"
    if [ "$ad_p1" != "$SECRET" ] || [ -z "$ad_p1" ]; then ad_p1=''; SECRET=''; say "  They did not match. Nothing changed."; return 1; fi
    if have iconv; then AD_NPB64=$(printf '"%s"' "$ad_p1" | iconv -f UTF-8 -t UTF-16LE 2>/dev/null | base64 | tr -d '\n')
    elif have python3; then AD_NPB64=$(printf '"%s"' "$ad_p1" | python3 -c 'import sys,base64; print(base64.b64encode(sys.stdin.read().encode("utf-16-le")).decode())')
    fi
    ad_p1=''; SECRET=''
    [ -n "$AD_NPB64" ] || { say "  Needs iconv or python3 to encode the password. Nothing changed."; return 1; }
}

do_ad() {
    need_root
    say "== AD rescue over LDAP: restore, enable and unlock domain users, and set passwords"
    why "when the DC has no SSH, no RDP and no paste, a management host can still reach it on port 636 and"
    say "        restore deleted scored users. That is what this does, one step at a time."
    say "  Rules this follows: list first, change only what you pick, stop after 2 failed logins,"
    say "  and remind you to file a PCR for every password it sets. Nothing changes until you type yes."
    ad_login || return 1
    while :; do
        say ""
        say "  1  List deleted users (read only)"
        say "  2  List disabled users (read only)"
        say "  3  List locked-out users (read only)"
        say "  4  Restore deleted users you pick          CHANGES AD"
        say "  5  Enable users you pick                   CHANGES AD"
        say "  6  Unlock users you pick                   CHANGES AD"
        say "  7  Set a new password for users you pick   CHANGES AD (then file a PCR)"
        say "  8  Turn off account lockout for the domain CHANGES AD"
        say "  Q  Done"
        ask "Pick one:"
        ad_l="$VAULT/.adlist.$$"
        case "$ANS" in
            1|4)
                AD_X="-E !1.2.840.113556.1.4.417"
                ad_q "CN=Deleted Objects,$AD_BASE" '(&(objectClass=user)(!(objectClass=computer))(isDeleted=TRUE))' sAMAccountName lastKnownParent whenChanged whenCreated 2>/dev/null |
                    ad_records > "$ad_l"
                AD_X=''
                say "  Deleted users ($(grep -c . "$ad_l")). Without the AD Recycle Bin they come back DISABLED with NO password:"
                say "  after restoring, use 7 (password) and then 5 (enable)."
                [ "$ANS" = 4 ] || { awk -F'\t' '{printf "    %-22s deleted %s  (was in %s)\n", $1, $4, $3}' "$ad_l"; rm -f "$ad_l"; continue; }
                ad_pick "$ad_l" "restore" || { rm -f "$ad_l"; continue; }
                say "  Plan: bring these back where they were (or to CN=Users if that place is gone):"
                printf '%s\n' "$AD_SEL" | awk -F'\t' '{print "    " $1 " -> " ($3 != "-" ? $3 : "CN=Users")}'
                if yes_ask "Restore them?"; then
                    ad_out=$(printf '%s\n' "$AD_SEL" | while IFS="$(printf '\t')" read -r an adn apar _ _ _; do
                            adn=$(ad_dn "$adn")
                            acn=$(printf '%s' "$adn" | sed 's/^[Cc][Nn]=//; s/\\0[Aa]DEL:.*//')
                            [ "$apar" != - ] || apar="CN=Users,$AD_BASE"
                            printf 'dn: %s\nchangetype: modify\ndelete: isDeleted\n-\nreplace: distinguishedName\ndistinguishedName: CN=%s,%s\n-\n\n' "$adn" "$acn" "$apar"
                        done | { AD_X="-e !1.2.840.113556.1.4.417"; ad_mod; })
                    ad_note_result restore "$ad_out"
                    autonote "AD rescue: restored deleted users: $(printf '%s\n' "$AD_SEL" | cut -f1 | tr '\n' ' ')"
                    fact "restored deleted domain users: $(printf '%s\n' "$AD_SEL" | cut -f1 | tr '\n' ' ')"
                    remind "restored AD users on $AD_DC: set their passwords (choice 7), enable them (5), and file PCRs"
                fi ;;
            2|5)
                ad_q "$AD_BASE" '(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))' sAMAccountName whenChanged whenCreated userAccountControl 2>/dev/null |
                    ad_records | grep -v -i -E '^(krbtgt|guest|defaultaccount|wdagutilityaccount)[[:space:]]' > "$ad_l"
                say "  Disabled users ($(grep -c . "$ad_l")):"
                [ "$ANS" = 5 ] || { awk -F'\t' '{printf "    %-22s changed %s  created %s\n", $1, $4, $5}' "$ad_l"; rm -f "$ad_l"; continue; }
                ad_pick "$ad_l" "enable" || { rm -f "$ad_l"; continue; }
                if yes_ask "Enable these accounts?"; then
                    ad_out=$(printf '%s\n' "$AD_SEL" | while IFS="$(printf '\t')" read -r an adn _ _ _ auac; do
                            adn=$(ad_dn "$adn")
                            case "$auac" in ''|*[!0-9]*) auac=514 ;; esac
                            anew=$(( auac - (auac / 2 % 2) * 2 ))
                            printf 'dn: %s\nchangetype: modify\nreplace: userAccountControl\nuserAccountControl: %s\n-\n\n' "$adn" "$anew"
                        done | ad_mod)
                    ad_note_result enable "$ad_out"
                    printf '%s\n' "$ad_out" | grep -q -i 'unwilling\|constraint' && say "  'Unwilling' or 'constraint' here usually means the account has no password yet: use 7 first."
                    autonote "AD rescue: enabled users: $(printf '%s\n' "$AD_SEL" | cut -f1 | tr '\n' ' ')"
                    fact "enabled domain users: $(printf '%s\n' "$AD_SEL" | cut -f1 | tr '\n' ' ')"
                fi ;;
            3|6)
                ad_q "$AD_BASE" '(&(objectCategory=person)(objectClass=user)(lockoutTime>=1))' sAMAccountName whenChanged whenCreated 2>/dev/null |
                    ad_records > "$ad_l"
                say "  Locked-out users ($(grep -c . "$ad_l")). Many at once = password guessing, or red team locking scored users:"
                [ "$ANS" = 6 ] || { awk -F'\t' '{printf "    %-22s changed %s\n", $1, $4}' "$ad_l"; rm -f "$ad_l"; continue; }
                ad_pick "$ad_l" "unlock" || { rm -f "$ad_l"; continue; }
                if yes_ask "Unlock these accounts?"; then
                    ad_out=$(printf '%s\n' "$AD_SEL" | while IFS="$(printf '\t')" read -r an adn _; do
                            printf 'dn: %s\nchangetype: modify\nreplace: lockoutTime\nlockoutTime: 0\n-\n\n' "$(ad_dn "$adn")"
                        done | ad_mod)
                    ad_note_result unlock "$ad_out"
                    autonote "AD rescue: unlocked users: $(printf '%s\n' "$AD_SEL" | cut -f1 | tr '\n' ' ')"
                    fact "unlocked domain users: $(printf '%s\n' "$AD_SEL" | cut -f1 | tr '\n' ' ')"
                    say "  Find who was guessing: the DC's failed logins (events 4625/4771), or the hunt on each box."
                fi ;;
            7)
                ask "Type the account names to set (like dduck mmouse), separated by spaces:"
                [ -n "$ANS" ] || continue
                : > "$ad_l"
                for an in $ANS; do
                    ad_q "$AD_BASE" "(&(objectCategory=person)(sAMAccountName=$an))" sAMAccountName whenChanged whenCreated userAccountControl 2>/dev/null | ad_records >> "$ad_l"
                done
                [ -s "$ad_l" ] || { say "  None of those names were found (deleted ones must be restored first: choice 4)."; rm -f "$ad_l"; continue; }
                AD_SEL=$(cat "$ad_l")
                say "  Found: $(cut -f1 "$ad_l" | tr '\n' ' ')"
                say "  Scored users: the scoring engine logs in with these passwords. Use the password your PCR will say."
                ad_new_password || { rm -f "$ad_l"; continue; }
                if yes_ask "Set this password for: $(cut -f1 "$ad_l" | tr '\n' ' ')?"; then
                    ad_out=$(printf '%s\n' "$AD_SEL" | while IFS="$(printf '\t')" read -r an adn _; do
                            printf 'dn: %s\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: %s\n-\n\n' "$(ad_dn "$adn")" "$AD_NPB64"
                        done | ad_mod)
                    ad_note_result password "$ad_out"
                    ad_names=$(cut -f1 "$ad_l" | tr '\n' ' ')
                    autonote "AD rescue: set new passwords for: $ad_names (PCR needed)"
                    fact "set new passwords for domain users: $ad_names"
                    remind "FILE A PCR on the scoring site for: $ad_names (passwords set at $(date '+%H:%M'))"
                    say "  NOW: file the PCR on the scoring site for: $ad_names"
                    say "  Apps that log in to AD as one of these accounts (SSO, wiki, mail) need the new password too."
                fi
                AD_NPB64='' ;;
            8)
                AD_X='-s base'
                ad_cur=$(ad_q "$AD_BASE" '(objectClass=domain)' lockoutThreshold 2>/dev/null | sed -n 's/^lockoutThreshold: //p')
                AD_X=''
                say "  Lockout now: an account locks after ${ad_cur:-?} wrong passwords (0 = never)."
                why "red team locks scored users on purpose by guessing wrong. 0 stops that, but allows unlimited guessing,"
                say "        so every password must be strong. The Default Domain Policy can put the old value back later."
                if yes_ask "Set lockout to 0 (never lock)?"; then
                    ad_out=$(printf 'dn: %s\nchangetype: modify\nreplace: lockoutThreshold\nlockoutThreshold: 0\n-\n' "$AD_BASE" | ad_mod)
                    ad_note_result lockout "$ad_out"
                    autonote "AD rescue: domain lockout threshold set to 0 (was ${ad_cur:-?})"
                fi ;;
            [Qq]|'') rm -f "$ad_l" "$AD_PWF"; break ;;
            *) say "  Pick 1-8 or Q." ;;
        esac
        rm -f "$ad_l"
    done
    rm -f "$AD_PWF"
    say "Done. Every change is in the team notes. Open reminders (PCRs): $(reminders_count)"
}

hu_add() { printf '%s\n' "$*" >> "$HUNDO"; chmod 600 "$HUNDO"; }

decoy_rearm() {
    [ -s "$DECOYS" ] || return 0
    dr_n="$DECOYS.new.$$"
    while read -r dr_p dr_u _; do
        [ -n "$dr_p" ] || continue
        printf '%s %s %s\n' "$dr_p" "$dr_u" "$(decoy_atime "$dr_p")"
    done < "$DECOYS" > "$dr_n"
    mv "$dr_n" "$DECOYS"; chmod 600 "$DECOYS"
}

chk_decoy() {
    [ -s "$DECOYS" ] || return 0
    sec decoy "Your decoy files (T1552.001, T1083: someone is searching this box for passwords)"
    do_o=''
    while read -r dc_p dc_u dc_a; do
        [ -n "$dc_p" ] || continue
        if [ ! -e "$dc_p" ]; then do_o="$do_o
  $dc_p is GONE: someone deleted or moved it"; continue; fi
        dc_n=$(decoy_atime "$dc_p")
        if [ -n "$dc_a" ] && [ -n "$dc_n" ] && [ "$dc_n" -gt "$dc_a" ]; then
            do_o="$do_o
  $dc_p was READ at $(date -r "$dc_n" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "epoch $dc_n") (this box's clock)"
        fi
        if [ -n "$dc_u" ] && [ "$dc_u" != - ]; then
            dc_l=$(auth_log | grep -F -w -- "$dc_u" | tail -3)
            [ -n "$dc_l" ] && do_o="$do_o
  someone tried the made-up login name $dc_u from that decoy:
$(say "$dc_l" | sed 's/^/      /')"
        fi
    done < "$DECOYS"
    dc_h=$(bait_hits decoy)
    [ -n "$dc_h" ] && do_o="$do_o
  the audit log shows who (newest last):
$dc_h"
    if [ -n "$do_o" ]; then
        say "$do_o" | sed '/^$/d'
        flag
        nxt "this is red team (or a teammate: ask first). The read time, the program and the address are your incident facts: sh first30-opnsense.sh facts. Then hunt for how they got in."
    else
        ok "no recorded read-time change in a decoy ($(grep -c . "$DECOYS") planted)"
    fi
}

do_decoy_body() {
    need_root
    dp=$1 dk=${2:-login}
    if [ -z "$dp" ]; then
        say "== Decoys (extra bait files; you can plant several)"
        if [ -s "$DECOYS" ]; then awk '{print "  " $1 "   (made-up login: " $2 ")"}' "$DECOYS"; else say "  None planted."; fi
        say "  Plant one:  sh first30-opnsense.sh decoy <full path> [login|admin]"
        say "    login = an old service login file.   admin = a fake remote-admin tool config."
        say "  Pick names only your team knows. Good places: /opt/<app>/, /srv/, /var/backups/, a home folder."
        why "red team's scripts grep for 'password' and read anything that looks like credentials. The decoy costs them time and tells you they are here."
        return 0
    fi
    case "$dp" in
        /root/*|/home/*|/opt/*|/srv/*|/var/backups/*) ;;
        *) say "Put the decoy under /root, /home, /opt, /srv or /var/backups (this script reads /etc and /tmp itself)."; return 1 ;;
    esac
    case "$dp" in "$VAULT"/*|*/.ssh/*) say "Not inside the vault or an .ssh folder. Pick another place."; return 1 ;; esac
    if [ -e "$dp" ] || [ -L "$dp" ]; then say "$dp already exists. Pick a new file name."; return 1; fi
    if [ ! -d "$(dirname "$dp")" ]; then say "The folder $(dirname "$dp") does not exist."; return 1; fi
    if [ "$(decoy_count)" -ge 12 ]; then say "12 decoys are planted already. That is plenty."; return 1; fi
    dn=$(( ($(date +%s) + $(decoy_count) * 7) % 90 + 10 ))
    for dw in archive mirror relay batch ingest; do
        du="svc_$dw$dn"
        grep -q "^$du:" /etc/passwd || break
    done
    dpw=$(od -An -tx1 -N 9 /dev/urandom 2>/dev/null | tr -d ' \n')
    case "$dk" in
        admin)
            {
                say "# remote admin agent - legacy config, kept for rollback"
                say "[server]"
                say "listen = 127.0.0.1:8443"
                say "operator = $du"
                say "auth_token = ${dpw:-7f3a91c2d4e5b6a7c8}"
                say "# callback disabled by ops, see ticket in wiki"
            } > "$dp" ;;
        *)
            {
                say "# service login for the nightly job - rotated, old value kept until cutover"
                say "host=$HOST"
                say "user=$du"
                say "password=${dpw:-Autumn2026!x}"
            } > "$dp" ;;
    esac
    chmod 644 "$dp"
    printf '%s %s %s\n' "$dp" "$du" "$(decoy_atime "$dp")" >> "$DECOYS"
    chmod 600 "$DECOYS"
    autonote "planted a decoy (list in $DECOYS)"
    say "Decoy planted: $dp   (made-up login name inside: $du)"
    say "The hunt checks read time only. noatime and caches can hide reads; no BSM per-file read audit is installed."
    say "Never open it yourself (cat, less, grep in that folder): that counts as a read."
}

decoy_paths() { awk '{print $1}' "$DECOYS" 2>/dev/null > "$VAULT/.decoypaths.$$"; }

v5_base() {
    vb_f="$VAULT/v5_${1}_$HOST.txt"
    vb_n="$VAULT/.v5_${1}.$$"
    sort -u > "$vb_n"
    if [ -L "$vb_f" ]; then rm -f "$vb_n"; say "TRAP $vb_f is a link"; return 0; fi
    if [ ! -f "$vb_f" ]; then
        mv "$vb_n" "$vb_f"; chmod 600 "$vb_f"
        return 0
    fi
    comm -13 "$vb_f" "$vb_n" | sed 's/^/NEW  /'
    comm -23 "$vb_f" "$vb_n" | sed 's/^/GONE /'
    rm -f "$vb_n"
}

do_plumbing() { need_root; chk_plumbing; decoy_rearm; }

mitre_name() {
    awk -v id="$1" 'BEGIN { split("T1003=OS Credential Dumping|T1003.001=LSASS Memory|T1003.003=NTDS|T1003.006=DCSync|T1014=Rootkit|T1021.001=Remote Desktop Protocol|T1021.004=SSH|T1036.003=Rename Legitimate Utilities|T1036.004=Masquerade Task or Service|T1036.005=Match Legitimate Resource Name or Location|T1037=Boot or Logon Initialization Scripts|T1037.003=Network Logon Script|T1040=Network Sniffing|T1053=Scheduled Task/Job|T1053.003=Cron|T1053.005=Scheduled Task|T1053.007=Container Orchestration Job|T1055=Process Injection|T1056=Input Capture|T1059.001=PowerShell|T1059.004=Unix Shell|T1068=Exploitation for Privilege Escalation|T1070.002=Clear Linux or Mac System Logs|T1070.003=Clear Command History|T1070.004=File Deletion|T1070.006=Timestomp|T1071=Application Layer Protocol|T1071.001=Web Protocols|T1078=Valid Accounts|T1083=File and Directory Discovery|T1090=Proxy|T1095=Non-Application Layer Protocol|T1098=Account Manipulation|T1098.004=SSH Authorized Keys|T1105=Ingress Tool Transfer|T1110=Brute Force|T1110.003=Password Spraying|T1113=Screen Capture|T1136=Create Account|T1136.001=Local Account|T1136.002=Domain Account|T1190=Exploit Public-Facing Application|T1197=BITS Jobs|T1205.002=Socket Filters|T1219=Remote Access Tools|T1222.002=Linux and Mac File and Directory Permissions Modification|T1484.001=Group Policy Modification|T1486=Data Encrypted for Impact|T1505=Server Software Component|T1505.003=Web Shell|T1505.004=IIS Components|T1529=System Shutdown/Reboot|T1531=Account Access Removal|T1543=Create or Modify System Process|T1543.002=Systemd Service|T1543.003=Windows Service|T1546=Event Triggered Execution|T1546.003=Windows Management Instrumentation Event Subscription|T1546.004=Unix Shell Configuration Modification|T1546.013=PowerShell Profile|T1547=Boot or Logon Autostart Execution|T1547.001=Registry Run Keys / Startup Folder|T1548=Abuse Elevation Control Mechanism|T1548.003=Sudo and Sudo Caching|T1552=Unsecured Credentials|T1552.001=Credentials In Files|T1552.006=Group Policy Preferences|T1554=Compromise Host Software Binary|T1556=Modify Authentication Process|T1556.003=Pluggable Authentication Modules|T1557=Adversary-in-the-Middle|T1557.001=LLMNR/NBT-NS Poisoning and SMB Relay|T1558=Steal or Forge Kerberos Tickets|T1558.001=Golden Ticket|T1558.003=Kerberoasting|T1558.004=AS-REP Roasting|T1562.001=Disable or Modify Tools|T1562.002=Disable Windows Event Logging|T1562.006=Indicator Blocking|T1564=Hide Artifacts|T1564.001=Hidden Files and Directories|T1564.004=NTFS File Attributes|T1570=Lateral Tool Transfer|T1572=Protocol Tunneling|T1574=Hijack Execution Flow|T1574.006=Dynamic Linker Hijacking|T1610=Deploy Container|T1620=Reflective Code Loading|T1649=Steal or Forge Authentication Certificates", a, "|")
        for (i in a) { split(a[i], kv, "="); if (kv[1] == id) { print kv[2]; exit } } }'
}

do_report() {
    need_root
    rp="$VAULT/report_${HOST}_$TS.txt"
    {
        say "===== FACTS for $HOST  (copy what you need; your team writes the words) ====="
        say "Box:        $HOST     OS: $(os_name)     kernel: $(uname -r)"
        say "Time:       $(date -u '+%Y-%m-%d %H:%M:%S') UTC     local: $(date '+%Y-%m-%d %H:%M:%S %Z')"
        if [ -f "$BASE" ]; then say "Baseline:   seal $(seal "$BASE")   (must match the seal on your paper)"; else say "Baseline:   none yet (sh first30-opnsense.sh recon)"; fi
        say ""
        say "--- Every address on this box (packet documentation) ---"
        ip_all | awk '{printf "  %-20s %-14s %s\n", $1, $2, substr($0, index($0, $3))}'
        if { have kubectl || have k3s; } && tmo k8s_cmd get namespaces >/dev/null 2>&1; then
            tmo k8s_cmd get svc -A --no-headers 2>/dev/null | awk '$3 == "LoadBalancer" || $3 == "NodePort" {print "  Kubernetes service " $1 "/" $2 " (" $3 "): external " $5 "  ports " $6}'
        fi
        have docker && docker ps --format '  container {{.Names}}: {{.Ports}}' 2>/dev/null | head -20
        say "  default gateway: $(route -n get default 2>/dev/null | awk '/gateway:/ {print $2}')     DNS: $(awk '/^nameserver/ {printf "%s ", $2}' /etc/resolv.conf 2>/dev/null)"
        say ""
        say "--- Listening services (port, program, account) ---"
        listen_accounts 2>/dev/null | head -40
        say ""
        say "--- Evidence saved in the vault (proof for an incident report) ---"
        if [ -s "$VAULT/quarantine/evidence_log.txt" ]; then sed 's/^/  /' "$VAULT/quarantine/evidence_log.txt" | tail -60; else say "  none saved yet (sh first30-opnsense.sh evidence <file>)"; fi
        say ""
        say "--- Addresses your team blocked, with first and last time each one appears in the logs ---"
        if [ -s "$VAULT/blocked.txt" ]; then
            while read -r rb_ip rb_rest; do
                [ -n "$rb_ip" ] || continue
                rb_l=$( { auth_log; cat /var/log/lighttpd/latest.log /var/log/apache2/access.log /var/log/httpd/access_log 2>/dev/null; } | grep -F -w -- "${rb_ip%/*}" )
                rb_f=$(say "$rb_l" | sed -n '1p' | cut -c1-70); rb_z=$(say "$rb_l" | sed -n '$p' | cut -c1-70)
                say "  $rb_ip   blocked $rb_rest"
                [ -n "$rb_f" ] && { say "      first seen: $rb_f"; say "      last seen:  $rb_z"; }
            done < "$VAULT/blocked.txt"
        else say "  none"; fi
        say ""
        say "--- Findings from the latest hunt, with their MITRE ATT&CK technique ---"
        rh=$(ls -t "$VAULT"/hunt_"$HOST"_*.txt 2>/dev/null | grep -v _details | head -1)
        if [ -n "$rh" ]; then
            say "  (from $rh)"
            sed -n '/^SUMMARY:/,$p' "$rh" | grep '^  - ' | while read -r _ rf; do
                say "  * $rf"
                for ri in $(printf '%s\n' "$rf" | grep -o -E 'T[0-9]{4}(\.[0-9]{3})?' | sort -u); do
                    rn=$(mitre_name "$ri"); say "      $ri  ${rn:-(look the name up on attack.mitre.org)}"
                done
            done
        else say "  no hunt has been run yet (sh first30-opnsense.sh hunt)"; fi
        say ""
        say "--- Your team's notes (what you changed, and when) ---"
        tail -25 "$NOTES" 2>/dev/null | sed 's/^/  /'
        say ""
        say "An incident report also needs, in your own words: how they got in, what was affected, what you did,"
        say "and how you stop it happening again. Follow your event's current reporting and tool rules."
    } 2>/dev/null | sanitize | tee "$rp"
    chmod 600 "$rp" 2>/dev/null
    say ""
    say "Saved: $rp"
}

do_note() {
    need_root
    if [ -z "$*" ]; then
        say "Usage: sh first30-opnsense.sh note \"what you did, and why\""
        exit 1
    fi
    printf '%s  %s  %s: %s\n' "$(now_utc)" "$HOST" "${SUDO_USER:-root}" "$*" >> "$NOTES"
    chmod 600 "$NOTES"
    say "Saved in $NOTES:"
    tail -n 1 "$NOTES" | sed 's/^/  /'
    say "The next hunt shows it next to the changes, so everyone knows this one was yours."
}

do_notes() {
    need_root
    if [ -s "$NOTES" ]; then sed 's/^/  /' "$NOTES"; else say "No notes yet. Write one: sh first30-opnsense.sh note \"what you did\""; fi
}

do_nets() {
    need_root
    if [ "$#" -eq 0 ]; then
        if [ -s "$VAULT/ournets.txt" ]; then say "Your networks: $(cat "$VAULT/ournets.txt")"
        else say "No networks saved. Example: sh first30-opnsense.sh nets 10.1.1.0/24 192.168.1.0/24"; fi
        return 0
    fi
    for n in "$@"; do valid_ip "$n" || { say "Not an IP network: $n (example: 10.1.1.0/24)"; exit 1; }; done
    say "$*" > "$VAULT/ournets.txt"
    chmod 600 "$VAULT/ournets.txt"
    say "Saved. Addresses outside $* are now marked in hunt, c2 and the login check."
}

pause() {
    say ""
    say "Press Enter to go back to the menu."
    read -r _ || exit 0
}

ask() {   # ask "question" -> answer in $ANS
    say ""
    say "$1"
    read -r ANS || exit 0
}

menu_header() {
    say ""
    say "======================================================================"
    say "First30 1.2.0 on $HOST ($(os_name))   $(date '+%H:%M')"
    if [ -f "$BASE" ]; then
        say "Baseline: made $(date -r "$(stat -f %m "$BASE")" '+%H:%M'), seal $(seal "$BASE") (must match your paper)"
        if [ -f "$VAULT/.stamp_$HOST" ]; then
            mago=$(( ($(date +%s) - $(date -r "$(stat -f %m "$VAULT/.stamp_$HOST")" +%s)) / 60 ))
            mw='minutes'; [ "$mago" = 1 ] && mw='minute'
            if [ "$mago" -ge 30 ]; then say "Last hunt: $mago $mw ago  <- time to hunt (choice 2)"
            else say "Last hunt: $mago $mw ago"; fi
        else
            say "No hunt yet. Hunt every 30 minutes (choice 2)."
        fi
    else
        say "No baseline yet: start with choice 1."
    fi
    if [ -n "$OURNETS" ]; then say "Your networks: $OURNETS"; else say "Your networks: not set (choice N)"; fi
    if [ -n "$LEARN" ]; then lm='ON: each check shows the command behind it'; else lm='off'; fi
    say "Learn mode: $lm"
    mh_r=$(reminders_count)
    [ "$mh_r" -gt 0 ] 2>/dev/null && say "Reminders: $mh_r open (R). First: $(head -1 "$REMIND" 2>/dev/null | cut -c1-90)"
    [ -s "$VAULT/.ontrack" ] && say "Back on track: before the SOS you were doing: $(cut -d'|' -f2- "$VAULT/.ontrack" | cut -c1-80)"
    [ -s "$PROTECT" ] || say "Protected addresses: none yet. Add the scoring engine and Black Team box (P)."
    say "----------------------------------------------------------------------"
    say "  1  Start of game: inventory, baseline and backup   (read only; saves copies)"
    say "  2  Hunt: what changed? Run every 30 minutes         (read only)"
    say "  3  Find C2: programs calling out (takes 30 seconds) (read only)"
    say "  4  Trace an address: where has it shown up?        (read only)"
    say "  5  Save evidence: copy a suspicious file safely     (the original is not touched)"
    say "  6  Write a team note: what you changed and why"
    say "  7  Show the team notes"
    say "  8  Block an address, in and out                    CHANGES the firewall"
    say "  9  Unblock an address                              CHANGES the firewall"
    say " 10  Plant a bait file (do this before 12)           CHANGES: adds one file"
    say " 11  Stop terminal spam (FreeBSD terminals)           CHANGES permissions (wall, write, terminals)"
    say " 12  FreeBSD audit capability/status                 read only; no Linux audit lock"
    say " 13  Turn off UID-0 SSH login at runtime              CHANGES sshd (UID-0 aliases)"
    say " 14  Harden this box, one step at a time (each step asks first)  CHANGES (undo-harden puts it back)"
    say " 15  Known bugs: old versions and loose settings red team uses    (read only)"
    say " 16  Domain check: is AD / the DC the real problem?               (read only)"
    say " 17  AD rescue over LDAP: restore, enable, unlock domain users    CHANGES AD (each step asks)"
    say " 18  Kick someone off: end their session and block them          CHANGES"
    say " 19  Restore a file or folder from the start-of-game backup      CHANGES that file (bad copy saved)"
    say " 20  Find where a password is written down                      (read only)"
    say " 21  Incident facts for a report (your team writes the report)   (read only; saves a facts file)"
    say " 22  Tripwire ports: log anyone who scans this box               CHANGES the firewall (logs only)"
    say " 23  Shared plumbing: what breaks if you change a password    (read only; do this FIRST)"
    say " 24  Plant a decoy file (more bait; several allowed)         CHANGES: adds one file"
    say " 25  Service confinement assessment (lock-svc)              read only; no systemd sandbox"
    say " 26  Scrub a leaked password out of the history files        CHANGES history files"
    say " 27  Put the saved firewall rules back                       CHANGES the firewall"
    say " 28  Report: every address, evidence, blocks and findings with MITRE IDs   (read only; saves a file)"
    say " 29  One account: look at it, lock it, or remove it          CHANGES only if you say yes (files are saved first)"
    say " 30  Local users: select rows to disable or re-enable       PREVIEW first"
    say " 31  SSH keys: select individual keys by owner and SHA256  PREVIEW first"
    say " 32  Encrypt, verify or recover backups and saved configurations"
    say "  S  SOS: something is wrong RIGHT NOW (start here when unsure)"
    say "  E  Explain an error message"
    say "  R  Reminders: PCRs to file, reports to write, what you were doing"
    say "  P  Protect addresses that must never be blocked (scoring engine, Black Team box)"
    say "  U  Odd device? Scout it: what is this box, and what to check first"
    say "  N  Set your team's networks (from the packet)"
    say "  L  Learn mode on/off"
    say "  Q  Quit"
    say "Type a choice and press Enter:"
}

do_menu() {
    need_root
    [ -z "$LEARN" ] && LEARN=1
    [ "$LEARN" = 0 ] && LEARN=''
    while :; do
        menu_header
        read -r ch || exit 0
        case "$ch" in
            1) ( do_recon; say ""; do_backup ); pause ;;
            2) ( do_hunt ); pause ;;
            3) ( do_c2 ); pause ;;
            4) ask "Address to trace (like 203.0.113.50):"; ( do_trace "$ANS" ); pause ;;
            5) ask "Full path of the file, or pid:<pid> for a running program:"; ( do_evidence "$ANS" ); pause ;;
            6) ask "Type the note and press Enter (example: changed root password; removed /etc/sudoers.d/domain-users):"
               [ -n "$ANS" ] && ( do_note "$ANS" ); pause ;;
            7) ( do_notes ); pause ;;
            8) ask "Address to block (like 203.0.113.50). Never the scoring engine:"
               ba=$ANS
               ask "Block $ba in and out of $HOST? Type yes to go ahead:"
               [ "$ANS" = yes ] && ( do_block "$ba" ); pause ;;
            9) ask "Address to unblock:"; ba=$ANS
               ask "Unblock $ba? Type yes to go ahead:"
               [ "$ANS" = yes ] && ( do_unblock "$ba" ); pause ;;
            10) ask "Where should the bait go? A believable name only your team knows, like /root/db_backup_creds.txt:"
                [ -n "$ANS" ] && ( do_bait "$ANS" ); pause ;;
            11) say ""; say "This turns off wall and write (chmod 000), kills running ones, and makes terminals and console screens 600."
                ask "Type yes to go ahead:"
                [ "$ANS" = yes ] && ( do_quiet ); pause ;;
            12) say ""; say "This inspects FreeBSD BSM audit support. Linux auditctl locking has no direct OPNsense equivalent."
                ask "Did your lead say yes? Type yes to go ahead:"
                [ "$ANS" = yes ] && ( do_auditd ); pause ;;
            13) say ""; say "This changes RUNTIME SSH root/UID-0 login, including any UID-0 aliases; console and tested non-UID-0 access are required."
                ask "Did your lead say yes? Type yes to go ahead:"
                [ "$ANS" = yes ] && ( do_ssh ); pause ;;
            14) ( do_harden ); pause ;;
            15) ( do_bugs ); pause ;;
            16) ( do_domain ); pause ;;
            17) ( do_ad ); pause ;;
            18) ( do_kick ); pause ;;
            19) ( do_restore ); pause ;;
            20) ( do_findpass ); pause ;;
            21) ( do_facts ); pause ;;
            22) ask "Type on to start the tripwire, off to stop it, or Enter to see who touched it:"
                ( do_trip "$ANS" ); pause ;;
            23) ( do_plumbing ); pause ;;
            24) ask "Full path for the decoy (like /opt/app/.old_admin_login), or Enter to list them:"; dq=$ANS; dk=login
                [ -n "$dq" ] && { ask "Kind: type login (an old service login) or admin (a fake remote-admin config):"; [ "$ANS" = admin ] && dk=admin; }
                ( do_decoy "$dq" "$dk" ); pause ;;
            25) ask "Service to fence in (an rc.d service name), or Enter for help:"; lq=$ANS; la=''
                [ -n "$lq" ] && { ask "Run it as which account? Enter keeps the account it has now:"; la=$ANS; }
                ( do_locksvc "$lq" "$la" ); pause ;;
            26) ( do_scrub ); pause ;;
            27) ( do_fwrestore ); pause ;;
            28) ( do_report ); pause ;;
            29) ask "Account name (Enter to list the accounts):"; ( do_user "$ANS" ); pause ;;
            30) ( do_access_menu users ) ;;
            31) ( do_access_menu keys ) ;;
            32) ( do_recovery ); pause ;;
            [Ss]) ( do_sos ); pause ;;
            [Ee]) ( do_why ); pause ;;
            [Rr]) ( do_reminders ); pause ;;
            [Pp]) ask "Addresses to protect from blocks (scoring engine, Black Team box), separated by spaces, or Enter to list:"
                  # shellcheck disable=SC2086
                  ( do_protect $ANS ); pause ;;
            [Uu]) ( do_scout ); pause ;;
            [Nn]) ask "Your team's networks from the packet, separated by spaces (like 10.1.1.0/24 192.168.1.0/24):"
                  if [ -n "$ANS" ]; then
                      # shellcheck disable=SC2086
                      ( do_nets $ANS ) && OURNETS=$(cat "$VAULT/ournets.txt" 2>/dev/null)
                  fi; pause ;;
            [Ll]) if [ -n "$LEARN" ]; then LEARN=''; else LEARN=1; fi ;;
            [Qq]) exit 0 ;;
            '') ;;
            *) say "Pick one of the choices in the list." ;;
        esac
    done
}

usage() {
    say "first30-opnsense.sh 1.2.0 - OPNsense/FreeBSD port. Run with no mode for the menu:  sh first30-opnsense.sh"
    say ""
    say "Usage: sh first30-opnsense.sh MODE"
    say "  preflight     verify OPNsense native APIs before a practice run"
    say "  recon         inventory + baseline (read only)"
    say "  backup        tar of OPNsense config, GUI files, homes, cron (skips what is missing)"
    say "  all           recon, then backup"
    say "  hunt          what changed since the last hunt, plus every check (run every 30 minutes)"
    say "  c2            programs calling out to a C2 server (watches for 30 seconds)"
    say "  trace IP      where an address shows up in the logs, first and last time"
    say "  evidence F    copy a suspicious file (or pid:<pid>) into the vault with its fingerprint"
    say "  note \"text\"   add a line to the team notes;  notes  shows them"
    say "  nets NETS     save your team's networks, like: nets 10.1.1.0/24 192.168.1.0/24"
    say "  block IP      cut an address off, in and out (no IP: put the saved blocks back)"
    say "  unblock IP    remove a block"
    say "  bait FILE     plant a bait file (before auditd)"
    say "  auditd        FreeBSD BSM audit capability/status (no Linux auditctl lock)"
    say "  ssh           runtime UID-0 SSH restriction, including any UID-0 aliases; with safety checks;  undo-ssh  puts it back"
    say "  quiet         stop terminal spam: wall/write permissions and current terminals; undo restores them;  undo-quiet"
    say ""
    say "More modes:"
    say "  sos           something is wrong right now: walks you through it (menu S)"
    say "  why \"error\"   explain an error message and the next step"
    say "  harden        hardening, one step at a time, each step asks;  undo-harden"
    say "  bugs          known bugs: old versions and loose settings (read only)"
    say "  domain        is AD / the DC the real problem? (read only)"
    say "  ad            AD rescue over LDAP: restore, enable, unlock users, set passwords"
    say "  kick X        end a session (address, account or pts/N) and block the address"
    say "  restore PATH  put a file or folder back from the start-of-game backup"
    say "  findpass      find where a password is written down"
    say "  facts X       incident facts and proof for an address, account or file"
    say "  trip on|off   tripwire ports that log scanners (no option: who touched them)"
    say "  protect IPs   addresses block and kick must never touch;  unprotect IPs"
    say "  reminders     PCRs to file, reports to write, what you were doing"
    say "  scout         odd device or not OPNsense: what is it, and what to check first"
    say ""
    say "And:"
    say "  plumbing      what breaks if you change a password: Vault, Keycloak, LDAP binds, domain join (read only)"
    say "  decoy FILE [login|admin]   plant another bait file; the hunt reports when anyone reads it"
    say "  lock-svc SVC [ACCOUNT]     assess service confinement (no systemd sandbox);  undo-lock-svc SVC"
    say "  scrub         remove a leaked password from history files (change the password first)"
    say "  fw-restore    put back the firewall rules saved by the last backup"
    say "  report        one block for the packet and for incident reports: every address, evidence with"
    say "                fingerprints, blocked addresses, and the latest findings with MITRE ATT&CK names"
    say ""
    say "  kit [again]   copy the scored programs' own files and loaded module files to the vault (backup does this too)"
    say "  user [NAME]   one account: everything about it, then lock it, clean it, or remove it (asks first)"
    say "  users         list managed users (menu 30)"
    say "  keys [--user NAME ...]   list SSH key entries and their IDs (menu 31)"
    say "  Menu 32   encrypt, verify, decrypt or restore a selected configuration"
    say "  users-disable | users-enable  --user NAME [--user NAME ...]"
    say "  keys-disable  | keys-enable   --key ID [--key ID ...]"
    say "  These four changes preview by default. Apply the same selection with"
    say "  --expect-config SHA256 --apply, adding --console-ready to disable."
    say "  Only use --console-ready with tested recovery access. Sessions stay open."
    say "Learn mode for any mode: sh first30-opnsense.sh learn hunt"
    say "Use an interactive SSH session (ssh -t) or the VM console. Read the PORT NOTES at the top of this file."
}

do_kick() {
    need_root
    kick_main "$@"
    km_r=$?
    facts_done
    return $km_r
}


# --- Embedded OPNsense native API adapter.
opn_native() {
    opn_tty=''
    case "$1" in users*|keys*|user-*) if [ -t 0 ]; then opn_tty=$(tty 2>/dev/null) || opn_tty=''; fi ;; esac
    F30_TTY="$opn_tty" VAULT="$VAULT" SUDO_USER="${SUDO_USER:-}" /usr/local/bin/php -f /dev/stdin -- "$@" <<'FIRST30_OPN_PHP'
<?php
// Embedded OPNsense adapter. Arguments/configuration are never evaluated as shell text.
ini_set('display_errors', 'stderr'); umask(0077);
function f30_fail($s) { throw new RuntimeException($s); }
function f30_out($v) { echo is_string($v) ? $v."\n" : json_encode($v, JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES|JSON_INVALID_UTF8_SUBSTITUTE)."\n"; }
function f30_cmd($args) {
    $o=tmpfile(); $e=tmpfile(); if (!$o||!$e) f30_fail('Cannot allocate command output');
    $p=proc_open($args,[0=>['file','/dev/null','r'],1=>$o,2=>$e],$pipes);
    if (!is_resource($p)) f30_fail('Cannot start '.$args[0]);
    $rc=proc_close($p);rewind($o);rewind($e);$out=stream_get_contents($o);$err=stream_get_contents($e);fclose($o);fclose($e);
    if ($rc!==0) f30_fail($args[0].' failed: '.trim($err)); return $out;
}
function f30_cidr($s) {
    $p=explode('/',$s);if(count($p)>2||!filter_var($p[0],FILTER_VALIDATE_IP))f30_fail('Invalid address/CIDR');
    $b=inet_pton($p[0]);$max=strlen($b)*8;$n=$p[1]??(string)$max;
    if(!ctype_digit($n)||(int)$n>$max)f30_fail('Invalid prefix');
    for($i=0;$i<strlen($b);$i++)$b[$i]=chr(ord($b[$i])&(255<<(8-max(0,min(8,(int)$n-$i*8)))));
    return [inet_ntop($b).'/'.(int)$n,$max===32?'inet':'inet6',(int)$n];
}
function f30_in($ip,$net) {
    [$n,,$bits]=f30_cidr($net);$a=@inet_pton($ip);$b=inet_pton(explode('/',$n)[0]);
    if($a===false||strlen($a)!==strlen($b))return false;
    for($i=0;$i<strlen($b);$i++){$m=(255<<(8-max(0,min(8,$bits-$i*8))))&255;if((ord($a[$i])&$m)!==(ord($b[$i])&$m))return false;}
    return true;
}
function f30_get($path,$default=[]) {
    global $config;$v=$config;
    foreach(explode('/',$path)as$k){if(!is_array($v)||!array_key_exists($k,$v))return $default;$v=$v[$k];}return $v;
}
function f30_has($path) { $sentinel=new stdClass();return f30_get($path,$sentinel)!==$sentinel; }
function f30_set($path,$value) {
    global $config;$r=&$config;
    foreach(explode('/',$path)as$k){if(!isset($r[$k])||!is_array($r[$k]))$r[$k]=[];$r=&$r[$k];}$r=$value;
}
function f30_unset($path) {
    global $config;$keys=explode('/',$path);$last=array_pop($keys);$r=&$config;
    foreach($keys as$k){if(!isset($r[$k])||!is_array($r[$k]))return;$r=&$r[$k];}unset($r[$last]);
}
function f30_list($value) {
    $out=[];foreach((array)$value as$v)foreach(explode(',',(string)$v)as$x){$x=trim($x);if($x!=='')$out[]=$x;}return array_values(array_unique($out));
}
function f30_indexes() {
    if(function_exists('index_users'))$GLOBALS['userindex']=index_users();
    if(function_exists('index_groups'))$GLOBALS['groupindex']=index_groups();
}
function f30_vault() {
    $v=getenv('VAULT');
    if(!$v||$v[0]!=='/'||realpath($v)!==$v||is_link($v)||!is_dir($v)||fileowner($v)!==0||(fileperms($v)&0077))f30_fail('Unsafe vault');return $v;
}
function f30_private_file($p) {
    clearstatcache(true,$p);$st=@lstat($p);
    if(!$st||is_link($p)||!is_file($p)||$st['uid']!==0||($st['mode']&0077)||$st['nlink']!==1)f30_fail('Unsafe private state file: '.$p);
}
function f30_backup($label) {
    $p=f30_vault().'/config_'.$label.'_'.gmdate('Ymd-His').'_'.bin2hex(random_bytes(4)).'.xml';
    $data=file_get_contents('/conf/config.xml');$fp=fopen($p,'x');
    if(!$fp||$data===false)f30_fail('Cannot create recovery backup');
    if(fwrite($fp,$data)!==strlen($data)||!fflush($fp)||!chmod($p,0600)){fclose($fp);f30_fail('Configuration backup failed');}
    fclose($fp);f30_out('Recovery config: '.$p);return $p;
}
function f30_digest() { $v=hash_file('sha256','/conf/config.xml');if(!$v)f30_fail('Cannot fingerprint configuration');return $v; }
function f30_ha_guard() {
    foreach(['hasync/synchronizetoip','hasync/synchronizepeerip']as$p)if(f30_get($p,''))f30_fail('HA peer synchronization needs a topology-specific change plan.');
}
function f30_save($description,$before) {
    // OPNsense's native config lock reloads its object without replacing our planned global array.
    $cnf=\OPNsense\Core\Config::getInstance();$cnf->lock();
    try {
        if(!hash_equals($before,f30_digest()))f30_fail('Concurrent saved-configuration edit detected. Review and retry.');
        $r=write_config('first30-opnsense: '.$description);
        if($r===false||(is_int($r)&&$r<0))f30_fail('Native write_config failed; inspect the recovery copy.');
        // The native object contains the exact serialization passed to save(). A later GUI write is never adopted as ours.
        $written=hash('sha256',(string)$cnf);
        $GLOBALS['F30_DIGEST']=$written;
        if(!hash_equals($written,f30_digest()))f30_fail('Configuration changed during/after save. No rollback over independent edits was attempted.');
        f30_indexes();return $written;
    } finally {$cnf->unlock();}
}
function f30_reload_filter() {
    if(!function_exists('filter_configure_sync'))f30_fail('Native synchronous filter API unavailable');
    // OPNsense arguments are verbose and load_aliases, NOT pfSense's delete-states switch.
    filter_configure_sync(false,true);
    clearstatcache(true,'/tmp/rules.debug.error');
    if(is_file('/tmp/rules.debug.error')&&filesize('/tmp/rules.debug.error')>0)f30_fail('OPNsense reported a filter load error; inspect /tmp/rules.debug.error');
}
function f30_label($rule) {
    if(!class_exists('OPNsense\\Firewall\\Util')||!is_callable(['OPNsense\\Firewall\\Util','calcRuleHash']))f30_fail('Native firewall label/hash API unavailable');
    return \OPNsense\Firewall\Util::calcRuleHash($rule);
}
function f30_owned($r) { return str_starts_with($r['descr']??'','FIRST30_OPN '); }
function f30_verify_labels($newRules,$oldRules) {
    $live=f30_cmd(['/sbin/pfctl','-vvsr']);$labels=[];
    foreach($newRules as$r)if(f30_owned($r)){$id=f30_label($r);$labels[]=$id;if(!str_contains($live,$id))f30_fail('Expected OPNsense rule label absent: '.$id);}
    foreach($oldRules as$r)if(f30_owned($r)){$id=f30_label($r);if(!in_array($id,$labels,true)&&str_contains($live,$id))f30_fail('Removed OPNsense rule label is still active: '.$id);}
}
function f30_filter_change($newRules,$description) {
    f30_ha_guard();$before=$GLOBALS['F30_DIGEST'];$old=f30_get('filter/rule',[]);f30_backup('before_filter');
    f30_set('filter/rule',$newRules);$written=f30_save($description,$before);
    try{f30_reload_filter();f30_verify_labels(f30_get('filter/rule',[]),$old);}
    catch(Throwable$e){
        if(hash_equals($written,f30_digest())){
            try{f30_set('filter/rule',$old);f30_save('rollback failed filter change',$written);f30_reload_filter();f30_verify_labels($old,$newRules);}
            catch(Throwable$rollback){f30_fail($e->getMessage().'; rollback also failed: '.$rollback->getMessage());}
        }else f30_out('Independent configuration edit detected; rollback skipped to preserve it. Use the recovery copy with console review.');
        throw $e;
    }
}
function f30_rule($description,$family,$source,$destination,$direction='any',$protocol=null) {
    if(!function_exists('generate_uuid'))f30_fail('OPNsense UUID helper missing');
    $r=['@attributes'=>['uuid'=>generate_uuid()],'type'=>'block','interface'=>'','floating'=>'1','quick'=>'1',
        'direction'=>$direction,'ipprotocol'=>$family,'source'=>$source,'destination'=>$destination,'log'=>'1','descr'=>$description];
    if($protocol!==null)$r['protocol']=$protocol;return $r;
}
/* Selectable access management. Row numbers are bound to a single config digest.
 * No locks are held while the shell is waiting for input. */
const F30_OFF = '# first30-opnsense-disabled-key-v1:';
const F30_KEYS_LIMIT = 1048576;

function f30_display($value, $max=120) {
    $s = preg_replace('/[^\x20-\x7e]/', '?', (string)$value);
    return strlen($s)>$max ? substr($s,0,$max-3).'...' : $s;
}
function f30_expired($u) {
    if (empty($u['expires'])) return false;
    $t = strtotime($u['expires']);
    // Match the local authenticator and local_user_set, including the expiry day.
    return $t===false || strtotime('-1 day') > strtotime(date('m/d/Y', $t));
}
function f30_operators($users) {
    $names = [getenv('SUDO_USER')];
    if (function_exists('posix_getlogin')) $names[] = posix_getlogin();
    $tty = getenv('F30_TTY');
    if ($tty && str_starts_with($tty, '/dev/')) {
        try {
            foreach (explode("\n", f30_cmd(['/usr/bin/who'])) as $line) {
                $f = preg_split('/\s+/', trim($line));
                if (isset($f[1]) && '/dev/'.$f[1]===$tty) $names[] = $f[0];
            }
        } catch (Throwable $ignored) {}
    }
    // Follow the actual parents across su/sudo without printing command arguments.
    try {
        $ps = [];
        foreach (explode("\n", f30_cmd(['/bin/ps','-axo','pid=,ppid=,uid='])) as $line) {
            if (preg_match('/^\s*(\d+)\s+(\d+)\s+(\d+)\s*$/D',$line,$f)) $ps[$f[1]]=[$f[2],$f[3]];
        }
        $pid=getmypid(); $seen=[]; $uids=[];
        while ($pid>1 && isset($ps[$pid]) && !isset($seen[$pid])) {
            $seen[$pid]=true;
            [$pid,$uid]=$ps[$pid];
            if ($uid!=='0') $uids[$uid]=true;
        }
        foreach ($users as $u) if (isset($uids[$u['uid']])) $names[]=$u['name'];
    } catch (Throwable $ignored) {}
    return array_values(array_unique(array_filter($names,fn($n)=>is_string($n) && $n!=='')));
}
function f30_account_protection($u, $operators, $keys=false) {
    $name=$u['name']; $uid=(int)$u['uid'];
    // A root key is individually reversible. Never change root's account policy.
    if ($keys && $name==='root' && $uid===0 && ($u['scope']??'')==='system') return '';
    if ($uid<2000 || $uid>65000 || str_starts_with($name,'_') || ($u['scope']??'')==='system' || in_array($name,['root','installer'],true)) return 'built-in/system';
    if (!$keys && in_array($name,$operators,true)) return 'current login';
    if ($keys && empty($u['shell'])) return 'no login shell';
    if (!empty($u['shell'])) {
        if (!preg_match('/^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}$/D',$name)) return 'review name';
    } elseif (!preg_match('/^[a-zA-Z0-9_][a-zA-Z0-9_.@%+-]{0,319}$/D',$name)) return 'review name';
    return '';
}
function f30_access_users() {
    $users=f30_get('system/user',[]); $uids=[]; $names=[]; $root=false;
    if (!is_array($users) || !$users) f30_fail('No configured users found.');
    foreach ($users as $u) {
        $n=$u['name']??''; $id=(string)($u['uid']??'');
        if (!is_string($n) || $n==='' || preg_match('/[\x00-\x1f\x7f]/',$n) ||
            !preg_match('/^(0|[1-9][0-9]{0,9})$/D',$id) || (int)$id>2147483647 ||
            isset($uids[$id]) || isset($names[strtolower($n)])) {
            f30_fail('Duplicate or invalid configured name or UID. Review System > Access > Users.');
        }
        if (!in_array($u['disabled']??'0',['0','1',''],true)) f30_fail('Unexpected account policy flag. Review System > Access > Users.');
        if ($id==='0' && $n==='root' && ($u['scope']??'')==='system') $root=true;
        $uids[$id]=true; $names[strtolower($n)]=true;
    }
    if (!$root) f30_fail('Expected the system root account at UID 0. Check local recovery access.');
    return $users;
}
function f30_access_scope() {
    f30_ha_guard();
    if (f30_get('hasync/pfsyncpeerip','') || f30_get('hasync/pfsyncinterface',''))
        f30_fail('Review this HA configuration with the peer operator before changing access.');
    if (array_diff(f30_list(f30_get('system/webgui/authmode','')),['Local Database']))
        f30_fail('Remote GUI authentication needs a separate access review. Lists remain available.');
}
function f30_admin_guard($users, $exclude=[]) {
    foreach ($users as $u) {
        if (!in_array($u['name'],$exclude,true) && empty($u['disabled']) && !empty($u['password']) &&
            !f30_expired($u) && userHasPrivilege($u,'page-all') && !userHasPrivilege($u,'user-config-readonly')) return;
    }
    f30_fail('Refusing to remove the last enabled, unexpired local administrator with write privileges.');
}
function f30_key_text($u) {
    $encoded=$u['authorizedkeys']??'';
    if (!is_string($encoded) || strlen($encoded)>2*F30_KEYS_LIMIT ||
        ($raw=base64_decode($encoded,true))===false || str_contains($raw,"\0") || strlen($raw)>F30_KEYS_LIMIT)
        f30_fail('Invalid or oversized authorized keys field for '.f30_display($u['name']).'.');
    return $raw;
}
function f30_key_parts($u) {
    // Retain the exact delimiters, including blank lines and a final newline.
    return preg_split('/(\r\n|\n|\r)/', f30_key_text($u), -1, PREG_SPLIT_DELIM_CAPTURE);
}
function f30_key_count($u) {
    try { $text=f30_key_text($u); } catch (Throwable $e) { return null; }
    $count=0;
    foreach (preg_split('/[\r\n]+/', $text) as $s) {
        $s=ltrim($s," \t");
        if ($s!=='' && $s[0]!=='#') $count++;
    }
    return $count;
}
function f30_ssh_string($blob,&$p) {
    if ($p+4>strlen($blob)) return null;
    $len=unpack('N',substr($blob,$p,4))[1]; $p+=4;
    if ($len>strlen($blob)-$p) return null;
    $p+=$len;
    return substr($blob,$p-$len,$len);
}
function f30_key_fingerprint($type,$encoded) {
    $blob=base64_decode($encoded,true); $p=0;
    if ($blob===false || strlen($blob)>65536 || f30_ssh_string($blob,$p)!==$type) return null;
    // OpenSSH fingerprints the underlying public key for a certificate.
    $cert=str_ends_with($type,'-cert-v01@openssh.com');
    $base=$cert ? substr($type,0,-strlen('-cert-v01@openssh.com')) : $type;
    if ($cert && str_starts_with($base,'sk-')) $base.='@openssh.com';
    if ($cert && f30_ssh_string($blob,$p)===null) return null;
    $count=match ($base) {
        'ssh-ed25519'=>1, 'ssh-rsa','sk-ssh-ed25519@openssh.com'=>2, 'ssh-dss'=>4,
        'ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521'=>2,
        'sk-ecdsa-sha2-nistp256@openssh.com'=>3, default=>0
    };
    if (!$count) return null;
    $start=$p;
    for ($i=0; $i<$count; $i++) {
        $v=f30_ssh_string($blob,$p);
        if ($v===null || $v==='' || ($i===0 && str_contains($base,'ed25519') && strlen($v)!==32)) return null;
    }
    if ($cert) {
        $plain=pack('N',strlen($base)).$base.substr($blob,$start,$p-$start);
        $p+=12; // serial, type
        for ($i=0; $i<2; $i++) if (f30_ssh_string($blob,$p)===null) return null;
        $p+=16; // validity interval
        for ($i=0; $i<5; $i++) if (f30_ssh_string($blob,$p)===null) return null;
    } else { $plain=$blob; }
    if ($p!==strlen($blob)) return null;
    return 'SHA256:'.rtrim(base64_encode(hash('sha256',$plain,true)),'=');
}
function f30_key_metadata($line) {
    // Options form one quote-aware field. Never display forced commands or key data.
    $line=ltrim($line," \t");
    if ($line==='' || $line[0]==='#' || preg_match('/[\r\n\0]/',$line)) return null;
    $quoted=false; $len=strlen($line);
    for ($i=0; $i<$len; $i++) {
        $c=$line[$i];
        if ($c==='\\' && $i+1<$len) { $i++; continue; }
        if ($c==='"') $quoted=!$quoted;
        if (!$quoted && ($c===' ' || $c==="\t")) break;
    }
    if ($quoted || $i===$len) return null;
    $first=substr($line,0,$i);
    $options=!preg_match('/^(?:ssh-|ecdsa-|sk-)/D',$first);
    $tokens=preg_split('/[ \t]+/', $options ? ltrim(substr($line,$i)," \t") : $line, 3);
    if (count($tokens)<2) return null;
    $fp=f30_key_fingerprint($tokens[0],$tokens[1]);
    if (!$fp) return null;
    return ['type'=>$tokens[0], 'fingerprint'=>$fp, 'options'=>$options, 'comment'=>f30_display(trim($tokens[2]??''),64)];
}
function f30_access_rows($kind,$users,$operators) {
    $rows=[]; $copies=[];
    foreach ($users as $idx=>$u) {
        $n=$u['name']; $disabled=!empty($u['disabled']); $expired=f30_expired($u);
        $line=['idx'=>$idx,'name'=>$n,'uid'=>(string)$u['uid'],'expired'=>$expired,
            'guard'=>f30_account_protection($u,$operators,$kind==='keys'),
            'operator'=>in_array($n,$operators,true),'admin'=>userHasPrivilege($u,'page-all')];
        if ($kind==='users') {
            $rows[]=$line+['number'=>count($rows)+1,'disabled'=>$disabled,
                'kind'=>($line['uid']==='0'||!empty($u['shell']))?'OS':'GUI','keys'=>f30_key_count($u)];
            continue;
        }
        foreach (f30_key_parts($u) as $offset=>$stored) {
            if ($offset%2) continue;
            $s=ltrim($stored," \t"); $off=str_starts_with($s,F30_OFF);
            if (!$off && ($s==='' || $s[0]==='#')) continue;
            $original=$off ? base64_decode(substr($s,strlen(F30_OFF)),true) : $stored;
            $meta=$original===false ? null : f30_key_metadata($original);
            $fp=$meta['fingerprint']??'';
            if ($fp!=='' && !$off) $copies[$fp]=($copies[$fp]??0)+1;
            $row=$line+['number'=>count($rows)+1, 'disabled'=>$off, 'owner_off'=>$disabled || $expired,
                'offset'=>$offset, 'line'=>intdiv($offset,2)+1,
                'id'=>hash('sha256',implode("\0",[$n,$line['uid'],$offset,$stored]))];
            if (!$meta) $row['guard']='unrecognized line';
            $rows[]=$row+($meta??['type'=>'review','fingerprint'=>'','options'=>false,'comment'=>'']);
        }
    }
    if ($kind==='keys') {
        foreach ($rows as &$r) $r['copies']=($copies[$r['fingerprint']]??0)-(!$r['disabled'] && $r['fingerprint']!=='' ? 1 : 0);
        unset($r);
    }
    return $rows;
}
function f30_show_access($kind,$rows,$ids) {
    if (!$rows) { f30_out('No configured entries.'); return; }
    if ($kind==='users') {
        printf("%4s  %-20s %6s %-4s %-5s %-9s %4s  %s\n",'Row','User','UID','Type','Admin','Policy','Keys','Notes');
        foreach ($rows as $r) {
            $notes=array_filter([$r['guard'],$r['expired']?'expired':'']);
            printf("%4d  %-20s %6s %-4s %-5s %-9s %4s  %s\n",$r['number'],f30_display($r['name'],20),
                $r['uid'],$r['kind'],$r['admin']?'yes':'no',$r['disabled']?'disabled':'enabled',$r['keys']??'?',implode(', ',$notes));
            if (strlen($r['name'])>20) f30_out('      Full user   '.f30_display($r['name'],320));
        }
        f30_out('GUI = no configured OS shell. Keys = non-comment lines, ? = unreadable.');
        return;
    }
    printf("%4s  %-20s %-9s %4s  %s\n",'Row','Owner','Entry','Line','Key type');
    foreach ($rows as $r) {
        printf("%4d  %-20s %-9s %4d  %s\n",$r['number'],f30_display($r['name'],20),
            !$r['fingerprint']?'review':($r['disabled']?'disabled':'enabled'),$r['line'],$r['type']);
        if (strlen($r['name'])>20) f30_out('      Full owner  '.f30_display($r['name'],320));
        if ($r['fingerprint']) f30_out('      '.$r['fingerprint']);
        if ($r['comment']!=='') f30_out('      Comment   '.$r['comment']);
        $notes=array_filter([$r['guard'],$r['options']?'options present':'',$r['owner_off']?'owner disabled/expired':'',
            $r['uid']==='0'?'root key':'',$r['operator']?'current login':'',
            $r['copies']?'other enabled entries with this fingerprint: '.$r['copies']:'']);
        foreach ($notes as $note) f30_out('      '.$note);
        if ($ids && !$r['guard']) f30_out('      ID  '.$r['id']);
    }
    f30_out('Entry status is saved policy. Other key sources and live sessions are separate.');
}
function f30_access_options($kind,$change,$args) {
    $opts=['targets'=>[],'apply'=>false,'ready'=>false,'menu'=>false,'expect'=>null,'rows'=>null];
    $selector=$kind==='users'?'--user':'--key';
    for ($i=0; $i<count($args); $i++) {
        $flag=$args[$i];
        if (($change && $flag===$selector) || (!$change && $kind==='keys' && $flag==='--user')) {
            $v=$args[++$i]??'';
            if ($v==='' || $v[0]==='-') f30_fail('Missing selection value.');
            $opts['targets'][]=$v;
        } elseif ($flag==='--expect-config' && $opts['expect']===null) {
            $opts['expect']=$args[++$i]??'';
            if (!preg_match('/^[a-f0-9]{64}$/D',$opts['expect']) || !hash_equals($GLOBALS['F30_DIGEST'],$opts['expect']))
                f30_fail('Configuration changed or invalid snapshot. Refresh the list and select again.');
        } elseif ($change && $flag==='--rows' && $opts['rows']===null) {
            $opts['rows']=trim($args[++$i]??'');
        } elseif (!$change && $flag==='--menu' && !$opts['menu']) $opts['menu']=true;
        elseif ($change && $flag==='--apply' && !$opts['apply']) $opts['apply']=true;
        elseif ($change && $flag==='--console-ready' && !$opts['ready']) $opts['ready']=true;
        else f30_fail('Unknown, repeated or incompatible access option. See help.');
    }
    if (($opts['apply'] || $opts['rows']!==null) && $opts['expect']===null)
        f30_fail('Use --expect-config with the SHA256 from the list or preview.');
    if ($opts['rows']!==null && $opts['targets']) f30_fail('Use either row numbers or explicit identities.');
    if ($change && !$opts['targets'] && $opts['rows']===null) f30_fail('Select at least one '.$selector.' value.');
    $opts['targets']=array_values(array_unique($opts['targets']));
    return $opts;
}
function f30_access_selection($kind,$rows,$opts) {
    if ($opts['rows']!==null) {
        $s=$opts['rows'];
        if (strlen($s)>4096 || !preg_match('/^[1-9]\d*(?:(?:[ \t]*,[ \t]*|[ \t]+)[1-9]\d*)*$/D',$s))
            f30_fail('Use positive row numbers separated by spaces or commas.');
        $values=array_unique(preg_split('/[ \t,]+/',$s)); $field='number';
    } else {
        $values=$opts['targets']; $field=$kind==='users'?'name':'id';
    }
    $lookup=array_column($rows,null,$field); $result=[];
    foreach ($values as $value) {
        if (!isset($lookup[$value])) f30_fail('A selected entry is absent or changed. Refresh the list.');
        $result[]=$lookup[$value];
    }
    return $result;
}
function f30_access_plan($kind,$disable,$users,$chosen) {
    $after=$users; $selected=[]; $parts=[];
    foreach ($chosen as $r) {
        $i=$r['idx']; $selected[$i]=$users[$i];
        if ($r['guard']!=='') f30_fail('Row '.$r['number'].' is protected or unreadable ('.$r['guard'].').');
        if ($r['disabled']===$disable) f30_fail('Row '.$r['number'].' is already in that state. No batch applied.');
        if ($kind==='users') {
            if (!$disable && $r['expired']) f30_fail('Review this expired account in System > Access > Users before enabling it.');
            $after[$i]['disabled']=$disable?'1':'0';
        } else {
            $parts[$i]??=f30_key_parts($users[$i]);
            $stored=$parts[$i][$r['offset']];
            $parts[$i][$r['offset']]=$disable ? F30_OFF.base64_encode($stored) :
                base64_decode(substr(ltrim($stored," \t"),strlen(F30_OFF)),true);
        }
    }
    foreach ($parts as $i=>$lines) {
        $raw=implode('',$lines);
        if (strlen($raw)>F30_KEYS_LIMIT) f30_fail('Modified key field would exceed 1 MiB.');
        $after[$i]['authorizedkeys']=base64_encode($raw);
    }
    if ($kind==='users' && $disable) f30_admin_guard($after);
    return [$after,$selected];
}
function f30_access_master($name,$uid) {
    $file=@fopen('/etc/master.passwd','r');
    if (!$file) f30_fail('Cannot verify the local account database.');
    $match=null;
    try {
        while (($line=fgets($file))!==false) {
            $fields=explode(':',rtrim($line,"\r\n"));
            if ($fields[0]!==$name && ($fields[2]??null)!==$uid) continue;
            if (count($fields)!==10 || $fields[0]!==$name || $fields[2]!==$uid || $match!==null)
                f30_fail('Missing or ambiguous OS identity for '.$name.'.');
            $match=$fields;
        }
        if (!feof($file) || !$match) f30_fail('Cannot verify local OS identity for '.$name.'.');
    } finally { fclose($file); }
    return $match;
}
function f30_access_runtime($u) {
    $name=$u['name']; $uid=(string)$u['uid']; $root=$uid==='0';
    $os=f30_os_user($name); $byUid=posix_getpwuid((int)$uid);
    if (!$root && empty($u['shell'])) {
        if ($os || $byUid!==false) f30_fail('GUI-only identity conflicts with an OS account for '.$name.'.');
        return null;
    }
    $home=$root?'/root':'/home/'.$name;
    if (!$os || (string)$os['uid']!==$uid || !$byUid || $byUid['name']!==$name || $os['dir']!==$home || empty($u['password']))
        f30_fail('OS identity, home or saved credentials need review for '.$name.'.');
    $master=f30_access_master($name,$uid);
    if ($master[7]!==str_replace([':','!','@'],' ',$u['descr']??''))
        f30_fail('OS account description differs from saved policy for '.$name.'. Reconcile before native regeneration.');
    $inactive=!empty($u['disabled']) || f30_expired($u);
    $admin=$root || userHasPrivilege($u,'page-all');
    $shell=$root ? (($u['shell']??'')?:'/usr/local/sbin/opnsense-shell') : ($admin?$u['shell']:'/usr/sbin/nologin');
    // Integrated authentication uses a placeholder. Never overwrite a separate OS password.
    if ($master[1]!==($inactive && !$root?'*LOCKED**':'*') || $master[3]!==($admin?'0':'65534') ||
        $master[8]!==$home || $master[9]!==$shell)
        f30_fail('OS lock, password placeholder, group, home or shell differs from OPNsense policy for '.$name.'.');
    clearstatcache(true);
    if (!$root && !in_array(realpath('/home'),['/home','/usr/home'],true)) f30_fail('Unexpected home directory root.');
    $ssh=$home.'/.ssh'; $file=$ssh.'/authorized_keys';
    foreach ([$home,$ssh,$file] as $path) {
        if (is_link($path)) f30_fail('Refusing a symlink in the key path for '.$name.'.');
        if ($path!==$home && !file_exists($path)) continue;
        $st=@lstat($path);
        if (!$st || !in_array($st['uid'],[0,(int)$uid],true) || ($st['mode']&0022) ||
            ($path===$file ? (!is_file($path) || $st['nlink']!==1 || $st['size']>F30_KEYS_LIMIT+1) : !is_dir($path)))
            f30_fail('Unsafe key file or directory for '.$name.'. Check ownership, links and permissions.');
    }
    $raw=f30_key_text($u);
    // OPNsense local_user_set collapses CR/LF runs and appends one LF, even
    // when the stored text already had a final newline. Disabled users have no file.
    $expected=($inactive || $raw==='') ? null : implode("\n",preg_split('/[\n\r]+/',$raw))."\n";
    $actual=is_file($file)?file_get_contents($file):null;
    if ($actual!==$expected) f30_fail('Live authorized_keys differs from saved policy for '.$name.'. Review before synchronizing.');
    unset($master[1]); // The policy-specific lock value was checked above.
    return $master;
}
function f30_access_log($fp,$event,$data=[]) {
    $line=json_encode(['utc'=>gmdate('c'),'event'=>$event]+$data, JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES)."\n";
    if (fwrite($fp,$line)!==strlen($line) || !fflush($fp)) f30_fail('Could not write the private access log.');
}
function f30_assert_snapshot($digest) {
    if (!hash_equals($digest,f30_digest())) f30_fail('Concurrent configuration edit. Review the saved policy and refresh the list.');
}
function f30_apply_access($action,$chosen,$before,$after,$selected,$runtime) {
    $backup=f30_backup('before_access');
    f30_private_file($backup);
    if (!hash_equals($before,hash_file('sha256',$backup))) f30_fail('Recovery copy does not match the preview.');
    f30_assert_snapshot($before);
    $path=substr($backup,0,-4).'.jsonl';
    $fp=@fopen($path,'x');
    if (!$fp || !chmod($path,0600)) f30_fail('Cannot create a private access log.');
    f30_out('Access log: '.$path);
    $targets=[];
    foreach ($chosen as $r) $targets[]=array_intersect_key($r,array_flip(['name','uid','line','fingerprint','id']));
    f30_access_log($fp,'started',['action'=>$action,'targets'=>$targets,'backup'=>$backup,'before'=>$before]);
    try {
        $groups=f30_get('system/group',[]);
        f30_set('system/user',$after);
        $saved=f30_save($action.' ('.count($chosen).' entries)',$before);
        \OPNsense\Core\Config::getInstance()->forceReload();
        $GLOBALS['config']=parse_config(); f30_indexes();
        f30_assert_snapshot($saved);
        if (f30_get('system/user',[])!==$after || f30_get('system/group',[])!==$groups)
            f30_fail('Saved users or groups differ from the reviewed change.');
        f30_access_log($fp,'saved',['after'=>$saved]);
        foreach ($selected as $i=>$old) {
            $u=$after[$i]; $name=$u['name'];
            f30_assert_snapshot($saved);
            if (f30_access_runtime($old)!==$runtime[$i]) f30_fail('Account changed before synchronization for '.$name.'.');
            if ($runtime[$i]!==null) {
                $native=$u; $native['descr']??='';
                if (local_user_set($native)===false) f30_fail('Native account update failed for '.$name.'.');
            }
            f30_assert_snapshot($saved);
            f30_cmd(['/usr/local/sbin/pluginctl','-c','user_changed',$name]);
            if (f30_access_runtime($u)!==$runtime[$i]) f30_fail('Unexpected OS metadata change for '.$name.'.');
            f30_access_log($fp,'synchronized',['user'=>$name]);
        }
        foreach ($selected as $i=>$old) {
            if (f30_access_runtime($after[$i])!==$runtime[$i]) f30_fail('Final account verification failed.');
        }
        f30_assert_snapshot($saved);
        f30_access_log($fp,'verified',['after'=>$saved]);
        f30_out('Saved policy and selected runtime accounts verified. Test a fresh login.');
    } catch (Throwable $e) {
        try { f30_access_log($fp,'needs-review'); } catch (Throwable $ignored) {}
        f30_fail('Access change needs review. Saved or live state may have changed. No automatic rollback. Recovery copy: '.$backup.'. '.$e->getMessage());
    } finally { fclose($fp); }
}
function f30_access($action,$args) {
    $parts=explode('-',$action,2); $kind=$parts[0]; $change=isset($parts[1]);
    $disable=($parts[1]??'')==='disable';
    $opts=f30_access_options($kind,$change,$args);
    $before=$GLOBALS['F30_DIGEST'];
    $users=f30_access_users(); $operators=f30_operators($users);
    $rows=f30_access_rows($kind,$users,$operators);
    if (!$change) {
        if ($opts['targets']) {
            if (array_diff($opts['targets'],array_column($users,'name'))) f30_fail('Unknown configured username.');
            $rows=array_filter($rows,fn($r)=>in_array($r['name'],$opts['targets'],true));
        }
        f30_show_access($kind,$rows,!$opts['menu']);
        if (!$rows && $opts['menu'] && $opts['expect']!==null) exit(2); // return to the submenu without a row prompt
        if (!$opts['menu']) f30_out('Config SHA256: '.$before);
        return;
    }
    $chosen=f30_access_selection($kind,$rows,$opts);
    f30_access_scope();
    if ($disable && $kind==='users' && !$operators) f30_fail('Cannot identify the operator. Use a logged-in console.');
    [$after,$selected]=f30_access_plan($kind,$disable,$users,$chosen);
    f30_out(($opts['apply']?'APPLY  ':'PREVIEW  ').$action.'  ('.count($chosen).' selected)');
    f30_out(($kind==='users'?'User policy':'Key entry').' change: '.($disable?'enabled -> disabled':'disabled -> enabled'));
    f30_out('Current selection');
    f30_show_access($kind,$chosen,false);
    if ($kind==='keys' && $disable) {
        $counts=array_count_values(array_column($chosen,'fingerprint')); $seen=[];
        foreach ($chosen as $r) {
            $fp=$r['fingerprint']; $remaining=$r['copies']+1-$counts[$fp];
            if ($remaining && empty($seen[$fp])) f30_out('WARNING: '.$remaining.' other enabled key entry/entries will remain for '.$fp);
            $seen[$fp]=true;
        }
        foreach ($selected as $i=>$old) {
            if (f30_key_count($after[$i])===0) f30_out('WARNING: No enabled key lines will remain for '.$old['name'].'.');
            if ($old['name']==='root' || in_array($old['name'],$operators,true))
                f30_out('WARNING: Recovery or current-login key. Confirm alternate access first.');
        }
    }
    if ($kind==='users' && !$disable) {
        foreach ($selected as $u) if (f30_key_count($u)) f30_out('Review stored SSH keys before enabling '.$u['name'].'.');
    }
    if ($kind==='keys' && !$disable) {
        foreach ($chosen as $r) {
            if ($r['options']) f30_out('Review saved key restrictions and forced commands for row '.$r['number'].' before restoring.');
            if ($r['owner_off']) f30_out('Row '.$r['number'].' will stay unavailable while its owner is disabled or expired.');
        }
    }
    f30_out('Existing sessions stay open. Check alternate authentication separately.');
    f30_out('Config SHA256: '.$before);
    if ($opts['apply'] && $disable && !$opts['ready']) f30_fail('Disabling access requires --console-ready after verifying console access.');
    $runtime=[];
    foreach ($selected as $i=>$u) {
        // Validate the stored field even when the account has no live key file.
        f30_key_text($u);
        $runtime[$i]=f30_access_runtime($u);
    }
    f30_assert_snapshot($before);
    if (!$opts['apply']) { f30_out('Preview only. No access changes made.'); return; }
    f30_apply_access($action,$chosen,$before,$after,$selected,$runtime);
}

function f30_accounts() {
    foreach(f30_get('system/user',[])as$u){
        $groups=local_user_get_groups($u);$priv=f30_list($u['priv']??[]);
        foreach(f30_get('system/group',[])as$g)if(in_array($g['name']??'',$groups,true))$priv=array_merge($priv,f30_list($g['priv']??[]));
        $hash=$u['password']??'';
        f30_out(['name'=>$u['name'],'uid'=>$u['uid'],'groups'=>$groups,'privileges'=>array_values(array_unique($priv)),
            'disabled'=>!empty($u['disabled']),'expires'=>$u['expires']??null,'shell'=>$u['shell']??'',
            'os_account_present'=>f30_os_user($u['name'])!==null,
            'key_lines'=>f30_key_count($u),
            'password_default'=>$hash===''||password_verify('opnsense',$hash)||password_verify($u['name'],$hash)]);
    }
}
function f30_snapshot_config() {
    foreach(['filter','nat','aliases','OPNsense','interfaces','virtualip','gateways','dhcpd','dhcpdv6','unbound','dnsmasq','openvpn','ipsec','wireguard','cron','installedpackages','sysctl','hasync']as$p)
        f30_out('CONFIG '.$p.' '.hash('sha256',json_encode(f30_get($p,[]))));
    foreach(f30_get('system/user',[])as$u){
        f30_out('CONFIG user '.$u['name'].' uid='.$u['uid'].' disabled='.(!empty($u['disabled'])?'yes':'no').' shell='.($u['shell']??'').' priv='.implode(',',f30_list($u['priv']??[])));
        f30_out('KEYS config:'.$u['name'].' '.hash('sha256',$u['authorizedkeys']??''));
        f30_out('PASSWORD config:'.$u['name'].' '.substr(hash('sha256',$u['password']??''),0,16));
    }
    foreach(f30_get('system/group',[])as$g)f30_out('GROUP config:'.$g['name'].' '.hash('sha256',json_encode($g)));
    foreach(['system/ssh','system/webgui','system/authserver','system/dnsserver','syslog']as$p)f30_out('CONFIG '.$p.' '.hash('sha256',json_encode(f30_get($p,[]))));
}
function f30_os_user($name) { $u=posix_getpwnam($name);return $u===false?null:$u; }
function f30_user_record($name,$mutating=false) {
    if(!preg_match('/^[A-Za-z_][A-Za-z0-9_.-]*$/D',$name))f30_fail('Unsupported username');
    $matches=[];foreach(f30_get('system/user',[])as$k=>$u)if(($u['name']??'')===$name)$matches[]=[$k,$u];
    if(count($matches)!==1)f30_fail('Missing/ambiguous managed account. OS-only accounts need native console review.');
    [$idx,$user]=$matches[0];$uid=(string)($user['uid']??'');
    if(!ctype_digit($uid))f30_fail('Invalid configured UID');
    $os=f30_os_user($name);$byUid=posix_getpwuid((int)$uid);
    if(($os&&(string)$os['uid']!==$uid)||($byUid!==false&&$byUid['name']!==$name))f30_fail('Configured/OS username-UID conflict; reconcile it before changing this account.');
    if($mutating){
        if((int)$uid<1000||($user['scope']??'')==='system'||in_array($name,['root','installer'],true))f30_fail('UID-0/system accounts are protected.');
        if(in_array($name,f30_operators(f30_get('system/user',[])),true))f30_fail('Current login account is protected.');
        if($os&&empty($user['shell']))f30_fail('OS account exists without a saved shell. Reconcile this drift through System > Access > Users first.');
        if($os&&$os['dir']!=='/home/'.$name){$resolved=realpath($os['dir']);if($resolved===false||$resolved!==realpath('/home/'.$name))f30_fail('Unexpected home path; use manual review.');}
    }
    return [$idx,$user,$os];
}
function f30_remove_member($member,$uid) {
    return array_values(array_filter(f30_list($member),fn($x)=>$x!==(string)$uid));
}
function f30_user_change($name,$op) {
    f30_ha_guard();[$idx,$user,$os]=f30_user_record($name,true);
    if(!in_array($op,['disable','enable','deadmin','keys','delete'],true))f30_fail('Unknown user action');
    $users=f30_get('system/user',[]);$groups=f30_get('system/group',[]);$changedGroups=[];$before=$GLOBALS['F30_DIGEST'];
    if(in_array($op,['disable','deadmin','delete'],true))f30_admin_guard($users,[$name]);
    if($op==='disable')$user['disabled']='1';
    elseif($op==='enable')unset($user['disabled']);
    elseif($op==='keys')unset($user['authorizedkeys']);
    elseif($op==='deadmin')$user['priv']=[];
    if($op==='deadmin'||$op==='delete')foreach($groups as$k=>$g){
        if($op==='delete'||!empty($g['priv'])||in_array($g['name']??'',['admins','wheel'],true)){
            if(!in_array((string)$user['uid'],f30_list($g['member']??[]),true))continue;
            $newMembers=f30_remove_member($g['member']??[],$user['uid']);
            if($newMembers!==($g['member']??[])){$groups[$k]['member']=$newMembers;$changedGroups[]=$groups[$k];}
        }
    }
    if($op==='delete'&&$os&&is_file('/var/cron/tabs/'.$name))f30_fail('A per-user cron exists. Preserve/remove it explicitly before deleting this account.');
    f30_backup('before_user');
    if($op==='delete'){unset($users[$idx]);$users=array_values($users);}else$users[$idx]=$user;
    f30_set('system/user',$users);if($changedGroups)f30_set('system/group',$groups);f30_save($op.' user '.$name,$before);
    // Never call the broad account sync: it can remove unrelated OS-only accounts.
    if($op==='delete'&&$os){
        $current=f30_os_user($name);if(!$current||(string)$current['uid']!==(string)$user['uid'])f30_fail('OS identity changed after save; no OS deletion attempted.');
        f30_cmd(['/usr/sbin/pw','userdel','-n',$name]);
        if(f30_os_user($name)!==null)f30_fail('OS account deletion not verified');
        $retainedHome=$os['dir'];
        if(is_dir($retainedHome)&&!is_link($retainedHome)){
            if(!chown($retainedHome,0)||!chgrp($retainedHome,0)||!chmod($retainedHome,0700))f30_fail('Account removed, but retained home needs console permission review.');
            f30_out('Retained home, root-only: '.$retainedHome);
        }
    }elseif($op!=='delete'&&!empty($user['shell'])){
        local_user_set($user);
        $current=f30_os_user($name);if(!$current||(string)$current['uid']!==(string)$user['uid'])f30_fail('Managed OS account regeneration was not verified.');
        if($op==='disable'||$op==='keys'){
            $kp=$current['dir'].'/.ssh/authorized_keys';if(is_file($kp)&&trim(file_get_contents($kp))!=='')f30_fail('Live authorized keys remain; inspect before assuming key access was revoked.');
        }
    }
    foreach($changedGroups as$g)local_group_set($g);
    if($op!=='delete')f30_cmd(['/usr/local/sbin/pluginctl','-c','user_changed',$name]);
    f30_out('Saved OPNsense account change: '.$name.' ('.$op.'). Verify System > Access > Users and a NEW authentication attempt.');
}
function f30_services() {
    foreach(['plugins_services','service_status','service_control_restart','service_control_get']as$fn)if(!function_exists($fn))f30_fail('Native service API missing: '.$fn);
    $out=[];foreach(plugins_services()as$s){$key=substr(hash('sha256',json_encode($s)),0,16);$out[$key]=$s;}return $out;
}
// BEGIN First30 recovery
const F30R_PLATFORM = 'opnsense';

function f30r_sources($base) {
    $found = [];
    foreach (scandir($base) as $name) {
        if (!preg_match('/^(?:config_[A-Za-z0-9_.-]+\.xml|firewall_[A-Za-z0-9_.-]+\.json|backup_[A-Za-z0-9_.-]+\.tgz)$/D',$name)) continue;
        $type = pathinfo($name, PATHINFO_EXTENSION);
        $found[$name] = ['path'=>$base.'/'.$name, 'type'=>$type, 'encrypted'=>false];
        if ($type === 'tgz') $found[$name]['sidecar'] = $base.'/'.$name.'.sha256';
    }
    return $found;
}

function f30r_save_checksum($path, $sha) {
    $fp = @fopen($path.'.sha256','xb');
    if (!$fp) f30r_error('Could not save the archive checksum. Do not use this copy.');
    try {
        if (!chmod($path.'.sha256',0600)) f30r_error('Could not secure checksum.');
        f30r_write($fp, $sha.'  '.$path."\n");
    } finally { fclose($fp); }
}

function f30r_lock($base) {
    $path = $base.'/.native.lock';
    if (file_exists($path) || is_link($path)) f30_private_file($path);
    $fp = @fopen($path,'c');
    if (!$fp || !flock($fp, LOCK_EX|LOCK_NB)) f30r_error('Another First30 operation is running.');
    if (!chmod($path,0600)) f30r_error('Cannot secure operation lock.');
    return $fp;
}

function f30r_log($action, $label) {
    $path = f30_vault().'/recovery/actions.jsonl';
    if (file_exists($path) || is_link($path)) f30_private_file($path);
    $line = json_encode(['time_utc'=>gmdate('c'),'action'=>$action,'file'=>$label])."\n";
    if (file_put_contents($path,$line,FILE_APPEND|LOCK_EX) !== strlen($line) || !chmod($path,0600))
        f30r_error('Recovery journal unavailable. Check the saved files and console.');
}

function f30r_install($base, $result, $before, $label) {
    $native = \OPNsense\Core\Config::getInstance();
    if (!is_callable([$native,'restoreBackup'])) f30r_error('Native restore unavailable. Use System > Configuration > Backups.');
    $stage = $base.'/recovery/.restore-'.bin2hex(random_bytes(12));
    $fp = @fopen($stage, 'xb');
    if (!$fp) f30r_error('Cannot stage the configuration.');
    try {
        if (!chmod($stage,0600)) f30r_error('Cannot secure the staging file.');
        f30r_write($fp,$result['data']);
        if (!fflush($fp) || !fsync($fp)) f30r_error('Cannot sync the staged configuration.');
        fclose($fp);
        f30r_assert_hash($stage, $result['sha256']);
        $safety = f30_backup('before_recovery');
        f30r_assert_hash($safety,$before);
        f30r_log('configuration-restore-start',$label);
        f30r_assert_hash('/conf/config.xml',$before);
        // restoreBackup acquires its own exclusive file lock. An outer
        // Config::lock on another handle would deadlock the native writer.
        try { $ok = $native->restoreBackup($stage); }
        catch (\Throwable $e) { $ok = false; }
        if (!$ok) f30r_error('Native restore failed. Verify the saved XML and safety backup before rebooting.');
    } finally {
        if (is_resource($fp)) fclose($fp);
        if (!unlink($stage)) f30r_error('Check for a leftover private recovery staging file.');
    }
}

// First30 v1. The platform, file type, size and block number are authenticated.
// One fresh salt and nonce prefix per file. Never accept a partial or extra block.
const F30R_BLOCK = 1048576;
const F30R_COST = 600000;
function f30r_error($message) { throw new \RuntimeException($message); }

function f30r_limit($type) {
    if ($type === 'xml') return 16 * 1024 * 1024;
    if (F30R_PLATFORM === 'opnsense' && $type === 'json') return 16 * 1024 * 1024;
    if (F30R_PLATFORM === 'opnsense' && $type === 'tgz') return 12 * 1024 * 1024 * 1024;
    f30r_error('Unknown backup format.');
}

function f30r_read($fp, $size) {
    $bytes = '';
    while (strlen($bytes) < $size) {
        $part = fread($fp, $size - strlen($bytes));
        if ($part === false || $part === '') f30r_error('Incomplete backup or read failure.');
        $bytes .= $part;
    }
    return $bytes;
}

function f30r_write($fp, $bytes) {
    if (fwrite($fp, $bytes) !== strlen($bytes)) f30r_error('Incomplete write. Check free space.');
}

function f30r_key($pass, $salt) {
    if (!function_exists('openssl_pbkdf2') || !function_exists('openssl_encrypt') ||
        !function_exists('openssl_decrypt') || !in_array('aes-256-gcm', openssl_get_cipher_methods(), true)) {
        f30r_error('PHP OpenSSL with AES-256-GCM and PBKDF2 is required. No plaintext fallback.');
    }
    if (strlen($pass) < 12 || strlen($pass) > 512 || strpbrk($pass, "\0\r\n") !== false)
        f30r_error('Use a unique backup passphrase of 12 to 512 bytes on one line.');
    $key = openssl_pbkdf2($pass, $salt, 32, F30R_COST, 'sha256');
    if (!is_string($key) || strlen($key) !== 32) f30r_error('Could not derive an encryption key.');
    return $key;
}

// A null output verifies without writing a plaintext copy. XML/JSON are bounded
// and retained only long enough for validation. Archives are always streamed.
function f30r_process($in, $out, $type, $mode, $pass = null) {
    if (!in_array($mode, ['plain','encrypt','decrypt'], true)) f30r_error('Invalid operation.');
    $size = fstat($in)['size'];
    $prefix = "F30B1\0" . F30R_PLATFORM . "\0" . $type . "\0";
    $limit = f30r_limit($type);
    if ($mode === 'decrypt') {
        $header = f30r_read($in, strlen($prefix) + 32);
        if (substr($header, 0, strlen($prefix)) !== $prefix)
            f30r_error('Wrong platform, file type or backup version.');
        $salt = substr($header, -32, 16);
        $nonce = substr($header, -16, 8);
        $length = unpack('J', substr($header, -8))[1];
        if ($length < 1 || $length > $limit ||
            $size !== strlen($header) + $length + 16 * (int)ceil($length / F30R_BLOCK))
            f30r_error('Truncated, oversized or malformed backup.');
    } else {
        $length = $size;
        if ($length < 1 || $length > $limit) f30r_error('Empty or oversized backup.');
        if ($mode === 'encrypt') {
            $salt = random_bytes(16);
            $nonce = random_bytes(8);
            $header = $prefix . $salt . $nonce . pack('J', $length);
        }
    }
    if ($mode !== 'plain') $key = f30r_key($pass, $salt);
    if ($mode === 'encrypt') f30r_write($out, $header);
    $hash = hash_init('sha256');
    $data = '';
    for ($i = 0, $left = $length; $left > 0; $left -= $n, $i++) {
        $n = min(F30R_BLOCK, $left);
        $index = pack('N', $i);
        $block = f30r_read($in, $n);
        if ($mode === 'decrypt') {
            $tag = f30r_read($in, 16);
            $block = openssl_decrypt($block, 'aes-256-gcm', $key, OPENSSL_RAW_DATA,
                $nonce . $index, $tag, $header . $index);
            if ($block === false) f30r_error('Authentication failed. Check the passphrase and backup integrity.');
        }
        hash_update($hash, $block);
        if ($type !== 'tgz') $data .= $block;
        if ($mode === 'encrypt') {
            $block = openssl_encrypt($block, 'aes-256-gcm', $key, OPENSSL_RAW_DATA,
                $nonce . $index, $tag, $header . $index, 16);
            if ($block === false || strlen($tag) !== 16) f30r_error('Encryption failed.');
            $block .= $tag;
        }
        if ($out !== null) f30r_write($out, $block);
    }
    if (fread($in, 1) !== '' || !feof($in)) f30r_error('Input changed during the operation.');
    return ['data'=>$data, 'sha256'=>hash_final($hash), 'bytes'=>$length];
}

function f30r_dir($path, $create = false) {
    clearstatcache(true, $path);
    if ($create && !file_exists($path) && !is_link($path) && !mkdir($path, 0700))
        f30r_error('Cannot create the private recovery directory.');
    $s = @lstat($path);
    if (!$s || ($s['mode'] & 0170000) !== 0040000 || $s['uid'] !== 0 || ($s['mode'] & 0077))
        f30r_error('Backup directories must be root-owned, mode 0700 and free of links.');
    return $path;
}

function f30r_open($path, $live = false) {
    clearstatcache(true, $path);
    $s = @lstat($path);
    if (!$s || ($s['mode'] & 0170000) !== 0100000 || $s['uid'] !== 0 ||
        $s['nlink'] !== 1 || ($s['mode'] & ($live ? 0022 : 0077)))
        f30r_error('Unsafe backup file. Check owner, permissions and links.');
    $fp = @fopen($path, 'rb');
    if (!$fp) f30r_error('Cannot open the backup.');
    $check = fstat($fp);
    if (!$check || $check['dev'] !== $s['dev'] || $check['ino'] !== $s['ino']) {
        fclose($fp);
        f30r_error('Backup changed during selection.');
    }
    return $fp;
}

function f30r_small($path) {
    $fp = f30r_open($path);
    try {
        if (fstat($fp)['size'] > 65536) f30r_error('Oversized backup metadata.');
        return stream_get_contents($fp);
    } finally { fclose($fp); }
}

function f30r_xml($bytes) {
    if (!class_exists('DOMDocument') || $bytes === '' || strpos($bytes, "\0") !== false ||
        stripos($bytes, '<!DOCTYPE') !== false || stripos($bytes, '<!ENTITY') !== false)
        f30r_error('Unsafe XML or missing PHP DOM support.');
    $doc = new \DOMDocument();
    $old = libxml_use_internal_errors(true);
    try {
        $ok = $doc->loadXML($bytes, LIBXML_NONET);
    } finally { libxml_clear_errors(); libxml_use_internal_errors($old); }
    if (!$ok || $doc->doctype || $doc->documentElement->tagName !== F30R_PLATFORM)
        f30r_error('Invalid XML or wrong firewall platform.');
    $x = new \DOMXPath($doc);
    if ($x->query('/*/system')->length !== 1 || $x->query('/*/interfaces')->length !== 1 ||
        !$x->query('/*/system/hostname[normalize-space()]')->length ||
        !$x->query('/*/system/user[normalize-space(name) and uid="0"]')->length ||
        !$x->query('/*/interfaces/*/if[normalize-space()]')->length)
        f30r_error('A full configuration with a local UID 0 account and interfaces is required.');
    $interfaces = [];
    foreach ($x->query('/*/interfaces/*/if') as $if) $interfaces[$if->parentNode->tagName] = trim($if->textContent);
    ksort($interfaces);
    $adminIds = ['0'];
    foreach ($x->query('/*/system/group[name="admins" or priv="page-all"]/member') as $members)
        $adminIds = array_merge($adminIds, array_map('trim', explode(',', $members->textContent)));
    $admin = false;
    foreach ($x->query('/*/system/user[normalize-space(name)]') as $user) {
        $uid = trim($x->evaluate('string(uid)', $user));
        if ($uid === '' || (!in_array($uid, $adminIds, true) &&
            !$x->query('priv[.="page-all"] | groupname[.="admins"]', $user)->length)) continue;
        if ($x->query('disabled[.!="0" and .!="off" and .!="false"]', $user)->length) continue;
        foreach ($x->query('bcrypt-hash | sha512-hash | md5-hash | password | authorizedkeys', $user) as $cred) {
            if (preg_match('/^[^*!]/', trim($cred->textContent))) { $admin = true; break 2; }
        }
    }
    $sections = [];
    foreach (['system','interfaces','filter','nat','vpn','openvpn','ipsec','dhcpd','OPNsense','installedpackages'] as $tag) {
        $node = $x->query('/*/'.$tag)->item(0);
        if ($node) $sections[$tag] = hash('sha256', $doc->saveXML($node));
    }
    return ['interfaces'=>$interfaces, 'admin'=>$admin, 'users'=>$x->query('/*/system/user')->length,
        'rules'=>$x->query('/*/filter/rule')->length, 'sections'=>$sections,
        'version'=>trim($x->evaluate('string(/*/version)')),
        'ha'=>(bool)$x->query('/*/hasync/*[(self::synchronizetoip or self::synchronizepeerip or self::pfsyncpeerip or self::pfsyncinterface) and normalize-space() and .!="off" and .!="0"] | /*/hasync/adminsync[.="on" or .="1"] | /*/virtualip/vip[mode="carp"]')->length];
}

function f30r_verify_data($type, $result) {
    if ($type === 'xml') return f30r_xml($result['data']);
    if ($type === 'json') {
        $j = json_decode($result['data'], true);
        if (($j['platform'] ?? '') !== 'OPNsense' || ($j['schema'] ?? '') !== 'first30-opnsense-firewall-1' ||
            !is_array($j['sections'] ?? null)) f30r_error('Unrecognized firewall snapshot.');
    }
    return null;
}

function f30r_id() { return gmdate('Ymd-His') . '-' . bin2hex(random_bytes(4)); }

// Use private staging and a fresh name. No partial file is ever selectable.
function f30r_transfer($entry, $dest, $pass = null, $encrypt = false) {
    $type = $entry['type'];
    $mode = $encrypt ? 'encrypt' : ($entry['encrypted'] ? 'decrypt' : 'plain');
    if ($encrypt && ($entry['encrypted'] || !$dest)) f30r_error('Select a plaintext source.');
    $fp = f30r_open($entry['path'], !empty($entry['current']));
    $out = $partial = null;
    try {
        if ($dest !== null) {
            f30r_dir(dirname($dest));
            $name = dirname($dest) . '/.partial-' . bin2hex(random_bytes(12));
            $out = @fopen($name, 'xb');
            if (!$out) f30r_error('Cannot create the output file.');
            $partial = $name;
            if (!chmod($name, 0600)) f30r_error('Cannot secure the output file.');
        }
        $result = f30r_process($fp, $out, $type, $mode, $pass);
        if (isset($entry['expected']) && !hash_equals($entry['expected'], $result['sha256']))
            f30r_error('Backup checksum mismatch. No output published.');
        $result['info'] = f30r_verify_data($type, $result);
        if ($out) {
            if (!fflush($out) || (function_exists('fsync') && !fsync($out)))
                f30r_error('Could not sync the recovery file.');
            fclose($out);
            $out = null;
            if (file_exists($dest) || is_link($dest) || !rename($partial, $dest))
                f30r_error('Output exists or cannot be published.');
            $partial = null;
        }
        return $result;
    } finally {
        fclose($fp);
        if (is_resource($out)) fclose($out);
        if ($partial !== null) @unlink($partial);
    }
}

function f30r_live() {
    return ['path'=>'/conf/config.xml', 'type'=>'xml', 'encrypted'=>false, 'current'=>true];
}

function f30r_inventory($base, $action) {
    $found = [];
    foreach (scandir(f30r_dir($base.'/recovery')) as $file) {
        if (preg_match('/^[0-9]{8}-[0-9]{6}-[a-f0-9]{8}\.(xml|json|tgz)(\.f30)?$/D', $file, $m)) {
            if (F30R_PLATFORM === 'pfsense' && $m[1] !== 'xml') continue;
            $found[$file] = ['path'=>$base.'/recovery/'.$file, 'type'=>$m[1], 'encrypted'=>isset($m[2])];
        }
    }
    foreach (f30r_sources($base) as $label=>$entry) $found[$label] = $entry;
    $rows = [];
    foreach ($found as $label=>$entry) {
        if (($action === '2' && $entry['encrypted']) || ($action === '4' && !$entry['encrypted']) ||
            ($action === '5' && $entry['type'] !== 'xml')) continue;
        $s = @lstat($entry['path']);
        if (!$s || ($s['mode'] & 0170000) !== 0100000) continue;
        $rows[] = ['label'=>$label, 'mtime'=>$s['mtime'], 'size'=>$s['size']] + $entry;
    }
    usort($rows, function($a,$b) { return [$b['mtime'],$b['label']] <=> [$a['mtime'],$a['label']]; });
    return $rows;
}

function f30r_stty($tty, $setting) {
    $pipes = [];
    $process = proc_open(['/bin/stty', $setting], [$tty, ['pipe','w'], ['file','/dev/null','w']], $pipes);
    if (!$process) f30r_error('Cannot control terminal echo.');
    $output = trim(stream_get_contents($pipes[1]));
    fclose($pipes[1]);
    if (proc_close($process) !== 0) f30r_error('Terminal control failed. Check echo before continuing.');
    return $output;
}

function f30r_input($prompt, $hidden = false) {
    $tty = @fopen('/dev/tty', 'r+');
    if (!$tty || !stream_isatty($tty)) f30r_error('Open an interactive terminal for recovery.');
    $state = null;
    try {
        if ($hidden) {
            $state = f30r_stty($tty, '-g');
            if ($state === '') f30r_error('Cannot save terminal settings.');
            f30r_stty($tty, '-echo');
        }
        // Keep the prompt in order with the OPNsense launcher's line filter.
        if (F30R_PLATFORM === 'opnsense') { echo $prompt, "\n"; flush(); }
        else fwrite($tty, $prompt);
        $line = fgets($tty, 4098);
        if ($line === false || substr($line, -1) !== "\n") f30r_error('Input cancelled or too long.');
        return rtrim($line, "\r\n");
    } finally {
        if ($state) {
            f30r_stty($tty, $state);
            fwrite($tty, "\n");
        }
        fclose($tty);
    }
}

function f30r_select($base, $action) {
    $rows = f30r_inventory($base, $action);
    if (!$rows) { echo "No matching backups. Create one first.\n"; return null; }
    printf("%4s  %-10s %10s  %s\n", '#', 'Format', 'KiB', 'Backup (UTC names)');
    foreach ($rows as $i=>$r)
        printf("%4d  %-10s %10d  %s\n", $i+1, $r['encrypted']?'Encrypted':'Plaintext',
            (int)ceil($r['size']/1024), $r['label']);
    $n = f30r_input('Select backup (0 = back): ');
    if ($n === '' || $n === '0') return null;
    if (!preg_match('/^[1-9][0-9]{0,7}$/D',$n) || !isset($rows[(int)$n-1])) f30r_error('Invalid backup number.');
    $entry = $rows[(int)$n-1];
    if (isset($entry['metadata'])) {
        $meta = json_decode(f30r_small($entry['metadata']),true);
        $entry['expected'] = $meta['sha256'] ?? '';
    } elseif (isset($entry['sidecar'])) {
        $entry['expected'] = substr(f30r_small($entry['sidecar']),0,64);
    }
    if (array_key_exists('expected',$entry) && !preg_match('/^[a-f0-9]{64}$/D',(string)$entry['expected']))
        f30r_error('Missing or invalid original backup checksum.');
    return $entry;
}

function f30r_preview($result, $live) {
    $target = $result['info'];
    $current = $live['info'];
    $changed = [];
    foreach (array_unique(array_merge(array_keys($target['sections']),array_keys($current['sections']))) as $tag)
        if (($target['sections'][$tag] ?? '') !== ($current['sections'][$tag] ?? '')) $changed[] = $tag;
    printf("%-22s %9s %9s\n", 'Configuration', 'Current', 'Backup');
    foreach (['users'=>'Local accounts','interfaces'=>'Interfaces','rules'=>'Legacy filter rules'] as $k=>$name)
        printf("%-22s %9d %9d\n", $name, $k==='interfaces'?count($current[$k]):$current[$k],
            $k==='interfaces'?count($target[$k]):$target[$k]);
    echo 'Selected sections with differences: ', implode(', ', $changed) ?: 'none', "\n";
    if ($target['interfaces'] !== $current['interfaces']) echo "Interface assignments differ. Use native remapping.\n";
    if ($target['ha'] || $current['ha']) echo "HA detected. Use a coordinated recovery plan.\n";
}

function f30r_guard($result, $live) {
    $a = $result['info'];
    $b = $live['info'];
    if (!$a || !$b) f30r_error('Only full XML configurations can be restored.');
    if (!$a['admin']) f30r_error('No enabled local administrator with configured authentication was found.');
    if ($a['ha'] || $b['ha']) f30r_error('HA recovery requires a coordinated restore.');
    if ($a['interfaces'] !== $b['interfaces']) f30r_error('Interface assignments differ. Use native recovery.');
    if ($a['version'] !== $b['version']) f30r_error('Configuration versions differ. Use native migration.');
    if (hash_equals($live['sha256'], $result['sha256'])) f30r_error('Already matches the saved configuration.');
}

function f30r_assert_hash($path, $expected) {
    if (@hash_file('sha256', $path) !== $expected)
        f30r_error('Configuration or safety copy changed. Inspect the console and verify the saved configuration before rebooting.');
}

function f30r_apply($base, $result, $live, $label) {
    f30r_guard($result, $live);
    if (hash('sha256', $result['data']) !== $result['sha256']) f30r_error('Invalid recovery payload.');
    $lock = f30r_lock($base);
    try {
        f30r_assert_hash('/conf/config.xml', $live['sha256']);
        f30r_install($base, $result, $live['sha256'], $label);
        f30r_assert_hash('/conf/config.xml', $result['sha256']);
        f30r_log('configuration-restored', $label);
    } finally { fclose($lock); }
    echo "Saved configuration verified. No reboot or service reload requested.\n";
    echo "Avoid further edits. Reboot from the console when ready, then test a new login and routed traffic.\n";
}

function f30r_menu($base) {
    $dir = f30r_dir($base.'/recovery', true);
    echo "\nBackup encryption and recovery\n";
    echo "  1) Create encrypted copy of current saved configuration\n";
    echo "  2) Encrypt an existing backup (keeps original)\n";
    echo "  3) Verify and preview a backup\n";
    echo "  4) Decrypt to a private file only\n";
    echo "  5) Restore full saved configuration (console required)\n";
    echo "  0) Back\n";
    echo "Private files: ",$dir,"\n";
    $action = f30r_input('Select: ');
    if ($action === '0' || $action === '') return;
    if (!in_array($action,['1','2','3','4','5'],true)) f30r_error('Invalid recovery option.');
    $entry = $action === '1' ? f30r_live() + ['label'=>'current config.xml'] : f30r_select($base,$action);
    if (!$entry) return;
    $encrypt = $action === '1' || $action === '2';
    $pass = $dest = null;
    if ($encrypt || $entry['encrypted']) {
        if ($encrypt) echo "Use a unique passphrase of 12 to 512 bytes. Keep it offline. Lost passphrases cannot be recovered.\n";
        $pass = f30r_input('Backup passphrase (hidden, blank cancels): ', true);
        if ($pass === '') return;
        if ($encrypt && !hash_equals($pass, f30r_input('Repeat passphrase (hidden): ', true)))
            f30r_error('Passphrases do not match.');
    }
    if ($entry['type'] === 'tgz' && ($encrypt || $action === '4')) {
        $space = @disk_free_space($dir);
        if ($space === false || $space < $entry['size'] * 1.01 + 16 * 1024 * 1024)
            f30r_error('Insufficient free space for a private archive copy and reserve.');
    }
    if ($action === '4' && f30r_input('Leave a root-only plaintext copy on disk? Type DECRYPT: ') !== 'DECRYPT') return;
    if ($encrypt || $action === '4') $dest = $dir.'/'.f30r_id().'.'.$entry['type'].($encrypt?'.f30':'');
    $result = f30r_transfer($entry, $dest, $pass, $encrypt);
    unset($pass);
    if ($dest) {
        echo $encrypt ? 'Encrypted copy: ' : 'Private plaintext copy: ', $dest, "\n";
        echo "Original files remain unchanged.\n";
        f30r_log($encrypt?'backup-encrypted':'backup-decrypted', basename($dest));
        if ($action === '4' && $entry['type']==='tgz') {
            f30r_save_checksum($dest,$result['sha256']);
            echo "Select this archive in menu 19 for individual file recovery.\n";
        } elseif ($action === '4' && $entry['type']==='json')
            echo "Select this snapshot in menu 27 for firewall recovery.\n";
        return;
    }
    echo $entry['encrypted'] ? "Authenticated encrypted backup.\n" : "Plaintext has no cryptographic proof of origin. Use only trusted backups.\n";
    echo 'Backup: ', $entry['label'], ' (', $result['bytes'], " bytes)\nSHA-256: ", $result['sha256'], "\n";
    if ($entry['type'] !== 'xml') { echo "File integrity only. Contents were not applied or extracted.\n"; return; }
    try { $live = f30r_transfer(f30r_live(),null); }
    catch (\RuntimeException $e) {
        if ($action === '5') throw $e;
        echo "Backup parsed. Cannot compare against the current configuration.\n";
        return;
    }
    f30r_preview($result, $live);
    if ($action !== '5') return;
    f30r_guard($result, $live);
    echo "Full restore can change addresses, users, keys, passwords, startup commands and firewall rules.\n";
    echo "Only restore a trusted same-release backup. Keep the recovery console open and stop other edits.\n";
    echo "A private plaintext safety backup will be made first. No automatic reboot.\n";
    $token = 'RESTORE '.substr($result['sha256'],0,8);
    if (f30r_input('With console access ready, type '.$token.' to replace the saved configuration: ') !== $token) {
        echo "Restore cancelled.\n"; return;
    }
    // The caller initializes native configuration libraries only for a confirmed restore.
    return [$base, $result, $live, $entry['label']];
}
// END First30 recovery
function f30_fw_paths() { return ['filter','nat','aliases','OPNsense/Firewall']; }
function f30_fw_values() { $out=[];foreach(f30_fw_paths()as$p)$out[$p]=['present'=>f30_has($p),'value'=>f30_get($p,[])];return $out; }
function f30_fw_apply($values) {foreach(f30_fw_paths()as$p){if($values[$p]['present'])f30_set($p,$values[$p]['value']);else f30_unset($p);}}
try {
    $action=$argv[1]??'';$a=array_slice($argv,2);
    if($action==='canonical'){f30_out(f30_cidr($a[0]??'')[0]);exit(0);}
    if($action==='valid-ip'){f30_cidr($a[0]??'');exit(0);}
    if($action==='in-net')exit(f30_in($a[0]??'',$a[1]??'')?0:1);
    if(php_uname('s')!=='FreeBSD'||!function_exists('posix_geteuid')||posix_geteuid()!==0||!is_file('/usr/local/opnsense/version/core'))f30_fail('Native operations require root on OPNsense/FreeBSD.');
    if ($action === 'recovery') {
        if ($a) f30_fail('Choose recovery from the menu.');
        $first30Recovery = f30r_menu(f30_vault());
        if (!$first30Recovery) exit(0);
    }
    // These includes stay at top level because native OPNsense code uses global state.
    foreach(['config.inc','util.inc','auth.inc','filter.inc','system.inc','interfaces.inc']as$f)require_once('/usr/local/etc/inc/'.$f);
    foreach(['parse_config','write_config','local_user_get_groups','local_user_set','local_group_set']as$fn)if(!function_exists($fn))f30_fail('OPNsense API unavailable: '.$fn);
    if(!class_exists('OPNsense\\Core\\Config'))f30_fail('OPNsense configuration object unavailable');
    if ($action === 'recovery') {
        f30r_apply(...$first30Recovery);
        exit(0);
    }
    $lockPath=f30_vault().'/.native.lock';if(file_exists($lockPath)||is_link($lockPath))f30_private_file($lockPath);
    $lock=fopen($lockPath,'c');if(!$lock||!flock($lock,LOCK_EX|LOCK_NB))f30_fail('Another native first30 operation is active.');chmod($lockPath,0600);
    global$config;$before=f30_digest();\OPNsense\Core\Config::getInstance()->forceReload();$config=parse_config();
    if(!hash_equals($before,f30_digest()))f30_fail('Configuration changed while reading. Retry in a quiet change window.');
    $GLOBALS['F30_DIGEST']=$before;f30_indexes();
    switch($action){
    case 'health':
        foreach(['filter_configure_sync','generate_uuid','posix_getpwnam','posix_getpwuid','userHasPrivilege','index_users','index_groups']as$fn)if(!function_exists($fn))f30_fail('Native capability missing: '.$fn);
        f30_services();f30_label([]);
        if (!is_readable('/etc/master.passwd')) f30_fail('Cannot verify local account state.');
        f30_out(['platform'=>'OPNsense','php'=>PHP_VERSION,'config'=>'/conf/config.xml','native_config_lock'=>'available','kit_version'=>'1.2.0','access_menus'=>'30 users, 31 SSH keys',
            'filter_sync_signature'=>'verbose=false, load_aliases=true','service_entries'=>count(f30_services()),'scope'=>'standalone OPNsense; validate this release on a clone']);break;
    case 'users':case 'keys':case 'users-disable':case 'users-enable':case 'keys-disable':case 'keys-enable':
        f30_access($action,$a);break;
    case 'accounts':f30_accounts();break;
    case 'snapshot':f30_snapshot_config();break;
    case 'config':
        $p=$a[0]??'';$allowed=['filter','nat','aliases','interfaces','virtualip','gateways','cron','installedpackages','system/ssh','system/webgui','system/authserver','hasync','syslog','sysctl','OPNsense/Firewall','OPNsense/cron','OPNsense/Unboundplus'];
        if(!in_array($p,$allowed,true))f30_fail('Unsupported inspection path');
        $value=f30_get($p,[]);
        $redact=function($v)use(&$redact){if(!is_array($v))return $v;foreach($v as$k=>&$x){if(preg_match('/password|passwd|secret|private|otp_seed|apikey/i',(string)$k))$x='<redacted>';else$x=$redact($x);}unset($x);return $v;};
        f30_out($redact($value));break;
    case 'authservers':
        foreach(f30_get('system/authserver',[])as$s)f30_out(array_intersect_key($s,array_flip(['name','type','host','ldap_port','ldap_urltype','ldap_basedn','ldap_authcn','ldap_binddn','ldap_caref','radius_auth_port'])));break;
    case 'config-backup':f30_backup('manual');break;
    case 'fw-backup':
        $label=$a[0]??'';if(!preg_match('/^[A-Za-z0-9_.-]+$/D',$label))f30_fail('Invalid snapshot label');
        $p=f30_vault().'/firewall_'.$label.'.json';$j=['schema'=>'first30-opnsense-firewall-1','platform'=>'OPNsense','saved_utc'=>gmdate('c'),'sections'=>f30_fw_values()];
        $fp=@fopen($p,'x');if(!$fp)f30_fail('Snapshot exists or cannot be created');
        $bytes=json_encode($j,JSON_PRETTY_PRINT|JSON_THROW_ON_ERROR);if(fwrite($fp,$bytes)!==strlen($bytes)||!chmod($p,0600)){fclose($fp);f30_fail('Snapshot write failed');}fclose($fp);f30_out($p);break;
    case 'fw-restore':
        f30_ha_guard();$p=$a[0]??'';if(dirname($p)!==f30_vault()){
            if(dirname($p)!==f30_vault().'/recovery' || !preg_match('/^[0-9]{8}-[0-9]{6}-[a-f0-9]{8}\.json$/D',basename($p)))
                f30_fail('Snapshot must be directly in this vault');
            f30r_dir(dirname($p));
        }f30_private_file($p);
        $j=json_decode(file_get_contents($p),true,512,JSON_THROW_ON_ERROR);
        if(($j['schema']??'')!=='first30-opnsense-firewall-1'||($j['platform']??'')!=='OPNsense')f30_fail('Use an OPNsense snapshot, not a pfSense firewall snapshot.');
        foreach(f30_fw_paths()as$k)if(!isset($j['sections'][$k])||!is_bool($j['sections'][$k]['present']??null)||(!is_array($j['sections'][$k]['value']??null)&&($j['sections'][$k]['value']??null)!==''))f30_fail('Invalid firewall section snapshot');
        $old=f30_fw_values();$oldRules=f30_get('filter/rule',[]);$before=$GLOBALS['F30_DIGEST'];f30_backup('before_fw_restore');
        f30_fw_apply($j['sections']);$written=f30_save('restore legacy and MVC firewall sections',$before);
        try{f30_reload_filter();f30_verify_labels(f30_get('filter/rule',[]),$oldRules);}
        catch(Throwable$e){if(hash_equals($written,f30_digest())){f30_fw_apply($old);f30_save('rollback failed firewall restore',$written);f30_reload_filter();}throw $e;}
        f30_out('Restored selected legacy/MVC firewall sections. Verify NEW management/client connections and scoring.');break;
    case 'block':case 'unblock':
        [$net,$family,$bits]=f30_cidr($a[0]??'');if($bits===0)f30_fail('An unrestricted /0 block is not allowed');
        $descr='FIRST30_OPN block '.$net;$rules=f30_get('filter/rule',[]);
        $kept=array_values(array_filter($rules,fn($r)=>!in_array($r['descr']??'cleared',[$descr.' src',$descr.' dst'],true)));
        if($action==='block')$kept=array_merge([
            f30_rule($descr.' src',$family,['address'=>$net],['any'=>'']),
            f30_rule($descr.' dst',$family,['any'=>''],['address'=>$net])],$kept);
        f30_filter_change($kept,$action.' '.$net);f30_out('SAVED '.$action.' '.$net);break;
    case 'trip-on':case 'trip-off':
        $rules=array_values(array_filter(f30_get('filter/rule',[]),fn($r)=>!str_starts_with($r['descr']??'','FIRST30_OPN trip ')));
        if($action==='trip-on'){
            $new=[];foreach($a as$port){if(!ctype_digit($port)||(int)$port<1||(int)$port>65535)f30_fail('Invalid tripwire port');
                foreach(['inet','inet6']as$fam)$new[]=f30_rule('FIRST30_OPN trip '.$port.' '.$fam,$fam,['any'=>''],['network'=>'(self)','port'=>$port],'in','tcp');}
            if(!$new)f30_fail('No tripwire ports');$rules=array_merge($new,$rules);
        }f30_filter_change($rules,$action);break;
    case 'trip-trackers':foreach(f30_get('filter/rule',[])as$r)if(str_starts_with($r['descr']??'','FIRST30_OPN trip '))f30_out(f30_label($r));break;
    case 'services':foreach(f30_services()as$key=>$s)f30_out($key.' '.($s['name']??'?').' '.(service_status($s)?'RUNNING':'STOPPED').' '.($s['description']??''));break;
    case 'service-restart':
        $target=$a[0]??'';$matches=[];foreach(f30_services()as$key=>$s)if($target===$key||$target===($s['name']??''))$matches[]=$s;
        if(count($matches)!==1)f30_fail('Missing/ambiguous service. Use an exact key from the current native inventory.');
        $s=$matches[0];$resolved=service_control_get($s['name'],$s);
        if(!is_array($resolved)||hash('sha256',json_encode($resolved))!==hash('sha256',json_encode($s)))f30_fail('Native service resolver did not uniquely select this exact instance. No restart attempted.');
        if(empty($s['configd']['restart'])&&empty($s['php']['restart'])&&empty($s['mwexec']['restart']))f30_fail('Selected service has no native restart handler');
        f30_backup('before_restart');f30_out(strip_tags((string)service_control_restart($s['name'],$s)));
        if(!empty($s['nocheck']))f30_out('Handler requested a restart; native entry has no process check. Verify application behavior.');
        elseif(!service_status($s))f30_fail('Service is not reporting running yet; inspect logs before retrying.');
        else f30_out('Native service reports running; verify client behavior.');break;
    case 'user-meta':
        [$idx,$u,$os]=f30_user_record($a[0]??'',false);
        f30_out((string)$u['uid']."\t".($os['dir']??'')."\t".($os?'os-present':'gui-only'));break;
    case 'user-check':f30_user_record($a[0]??'',true);break;
    case 'user-action':f30_user_change($a[0]??'',$a[1]??'');break;
    default:f30_fail('Unknown OPNsense native action');
    }
}catch(Throwable$e){file_put_contents('php://stderr','ERROR: '.$e->getMessage()."\n");exit(1);}
FIRST30_OPN_PHP
}


# --- OPNsense/FreeBSD implementations.
tmo() {
    case "$1" in ''|*[!0-9]*) tm_s=10 ;; *) tm_s=$1; shift ;; esac
    if have timeout; then timeout "$tm_s" "$@"; else "$@"; fi
}
os_name() { printf 'OPNsense %s / %s\n' "$(/usr/local/sbin/opnsense-version -v 2>/dev/null)" "$(uname -sr)"; }
init_kind() { say 'OPNsense configd/rc.syshook/config.xml'; }
file_time() { date -r "$(stat -f %m "$1")" '+%H:%M'; }
hash_file() { sha256 -q "$1" 2>/dev/null; }
seal() { hash_file "$1" | cut -c1-12 | sed 's/^\(....\)\(....\)\(....\)$/\1-\2-\3/'; }
cleanup() {
    for cl_f in "$VAULT"/.first30.*.$$ "$VAULT"/.pkgfiles.$$ "$VAULT"/.c2samples.$$ "$VAULT"/.ptab.$$ "$VAULT"/.stamp_new.$$ "$VAULT"/.trace.$$ "$VAULT"/.v5_*."$$" "$VAULT"/.hooks.$$ "$VAULT"/.decoypaths.$$ "$VAULT"/.scrub.$$ "$VAULT"/.auditconf.$$ "$VAULT"/.adpw.$$ "$VAULT"/.adlist.$$ "$VAULT"/.fp.$$; do
        [ -f "$cl_f" ] && [ ! -L "$cl_f" ] && rm -f "$cl_f"
    done
    return 0
}
vault_guard() {
    [ -L "$VAULT" ] && { say "STOP: vault is a symbolic link: $VAULT"; return 1; }
    vg=$(find "$VAULT" -type l -print 2>/dev/null | head -20)
    [ -z "$vg" ] || { say "STOP: links in the vault could redirect writes. Review these paths:"; say "$vg"; return 1; }
    [ "$(stat -f %u "$VAULT")" = 0 ] || { say 'STOP: vault must be owned by root.'; return 1; }
    chmod 700 "$VAULT" || return 1
}
need_root() {
    [ "$(uname -s)" = FreeBSD ] && [ -f /usr/local/etc/inc/config.inc ] && [ -f /usr/local/opnsense/version/core ] && [ -f /conf/config.xml ] || { say 'Requires OPNsense/FreeBSD. Use console menu option 8.'; exit 1; }
    [ "$(id -u)" = 0 ] || { say 'Run in a root OPNsense shell (UID 0).'; exit 1; }
    case "$VAULT" in /*) ;; *) say 'VAULT must be an absolute path.'; exit 1 ;; esac
    case "$VAULT" in /|/conf|/etc|/root|*'/../'*|*'/./'*|*[!A-Za-z0-9_./-]*) say 'Choose a dedicated vault path without spaces or path traversal.'; exit 1 ;; esac
    case "$MAXMB" in ''|*[!0-9]*) say 'MAXMB must be a positive integer.'; exit 1 ;; esac
    [ "$MAXMB" -gt 0 ] && [ "$MAXMB" -le 10240 ] || { say 'MAXMB must be 1..10240.'; exit 1; }
    [ ! -L "$VAULT" ] || { say 'STOP: VAULT is a symbolic link.'; exit 1; }
    mkdir -p "$VAULT" || exit 1
    vault_guard || exit 1
    # Reject symlinked parent components too; the native adapter trusts this path.
    [ "$(realpath "$VAULT")" = "$VAULT" ] || { say 'VAULT must be its canonical path (no linked parents or trailing slash).'; exit 1; }
    [ -x /usr/local/bin/php ] || { say 'OPNsense PHP CLI is missing.'; exit 1; }
    trap cleanup 0
    trap 'exit 130' INT
    trap 'exit 143' HUP TERM
    TS=$(date -u +%Y%m%d-%H%M%S)-$$-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')
    [ -n "$OURNETS" ] || { [ ! -s "$VAULT/ournets.txt" ] || OURNETS=$(cat "$VAULT/ournets.txt"); }
    if [ -s "$VAULT/bait.txt" ]; then read -r BAIT BAITUSER _ < "$VAULT/bait.txt"; fi
}
read_secret() {
    SECRET=''
    [ -t 0 ] || { say 'An interactive terminal is required to enter a secret.'; return 1; }
    say "$1"
    rs_saved=$(stty -g) || return 1
    trap 'stty "$rs_saved" 2>/dev/null; exit 130' INT
    trap 'stty "$rs_saved" 2>/dev/null; exit 143' HUP TERM
    stty -echo
    read -r SECRET || SECRET=''
    stty "$rs_saved"
    trap 'exit 130' INT
    trap 'exit 143' HUP TERM
    say ''
}
valid_ip() { opn_native valid-ip "$1" >/dev/null 2>&1; }
in_net() { [ -n "$1" ] && opn_native in-net "$1" "$2" >/dev/null 2>&1; }
from_package() {
    have pkg || return 2
    fp_r=$(realpath "$1" 2>/dev/null); [ -n "$fp_r" ] || fp_r=$1
    pkg which -q "$fp_r" >/dev/null 2>&1 && return 0
    case "$fp_r" in /bin/*|/sbin/*|/lib/*|/libexec/*|/usr/bin/*|/usr/sbin/*|/usr/lib/*|/usr/libexec/*|/boot/*|/etc/*) return 2 ;; esac
    return 1
}
pkg_owner() { pkg which -q "$1" 2>/dev/null; }
reinstall_cmd() { say 'Use System > Configuration > Backups or System > Firmware > Plugins; preserve the OPNsense repository configuration.'; }
packages() { pkg info 2>/dev/null; }
pkg_verify_kind() { have pkg && say pkg || say none; }
save_md5sums() {
    # Name retained for compatibility: SHA256 of selected critical files, not MD5.
    sm="$VAULT/critical_sha256_$HOST.txt"
    [ -e "$sm" ] && return 0
    for sm_f in /bin/sh /bin/ps /sbin/pfctl /usr/bin/procstat /usr/bin/sockstat /usr/sbin/sshd /usr/local/sbin/sshd /usr/local/bin/php /usr/local/sbin/php-fpm /usr/local/sbin/lighttpd /usr/local/etc/inc/auth.inc /usr/local/etc/inc/config.inc /usr/local/etc/inc/filter.inc; do
        [ -f "$sm_f" ] && printf '%s %s\n' "$(hash_file "$sm_f")" "$sm_f"
    done > "$sm"
    chmod 600 "$sm"
}
verify_pkgs() {
    if have pkg; then
        vp_log="$VAULT/.first30.pkgcheck.$$"
        tmo 45 pkg check -s -a > "$vp_log" 2>&1;vp_rc=$?
        grep -E -i 'checksum mismatch|failed|missing|not found|cannot open' "$vp_log" | head -60
        [ "$vp_rc" = 0 ] || say "INCOMPLETE OR MISMATCHES: pkg check exit $vp_rc (see package output or run by hand)"
        rm -f "$vp_log"
    else say 'UNAVAILABLE: pkg checksum verification'; fi
    if [ -s "$VAULT/critical_sha256_$HOST.txt" ]; then
        while read -r vp_h vp_f; do
            if [ ! -f "$vp_f" ]; then say "MISSING: $vp_f"
            elif [ "$(hash_file "$vp_f")" != "$vp_h" ]; then say "CHANGED since baseline: $vp_f"; fi
        done < "$VAULT/critical_sha256_$HOST.txt"
    fi
}

find_sshd() { for fs_s in /usr/sbin/sshd /usr/local/sbin/sshd; do [ -x "$fs_s" ] && { say "$fs_s"; return 0; }; done; return 1; }
find_cfg() { for fc_c in /usr/local/etc/ssh/sshd_config /usr/local/usr/local/etc/ssh/sshd_config; do [ -f "$fc_c" ] && { say "$fc_c"; return 0; }; done; return 1; }
proc_table() {
    PTAB="$VAULT/.ptab.$$"
    pt_raw="$VAULT/.first30.procstat.$$"
    if ! procstat -b -a > "$pt_raw" 2> "$pt_raw.err";then
        say 'Process executable inventory unavailable: procstat failed. The baseline/hunt was stopped.'
        rm -f "$pt_raw" "$pt_raw.err";return 1
    fi
    awk 'NR>1 && $1 ~ /^[0-9]+$/ && $NF ~ /^\// {print $1, $NF}' "$pt_raw" > "$PTAB"
    rm -f "$pt_raw" "$pt_raw.err"
}

proc_path() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    procstat -b "$1" 2>/dev/null | awk 'NR>1 && $NF ~ /^\// {print $NF;exit}'
}
host_pids() { ps -axo pid= | awk '$1 ~ /^[0-9]+$/ {print $1}'; }
locked_files() {
    find /conf /etc /root /home /usr/local/etc /usr/local/bin /usr/local/sbin -xdev -path "$VAULT" -prune -o -flags +uchg,schg,uappnd,sappnd -print 2>/dev/null
}
auth_log() {
    opn_log_files | while IFS= read -r al; do
        case "$al" in /var/log/audit/*|/var/log/system/*|/var/log/auth.log*|/var/log/system.log*) log_read "$al" ;; esac
    done
}
log_read() {
    case "$1" in *.gz) gzip -cd "$1" 2>/dev/null ;; *.bz2) bzip2 -cd "$1" 2>/dev/null ;; *)
        if have clog && file -b "$1" 2>/dev/null | grep -q -i 'circular'; then clog "$1" 2>/dev/null; else cat "$1" 2>/dev/null; fi ;;
    esac
}
listen_accounts() { sockstat -46 -l 2>/dev/null; }
listen_ports() { sockstat -46 -l -P tcp 2>/dev/null | awk 'NR>1 {n=split($6,a,":");print a[n]}' | sort -u | tr '\n' ' '; }
conns() {
    # sockstat maps ONLY firewall-owned sockets, not clients routed through PF.
    sockstat -46 -c -P tcp 2>/dev/null | awk 'NR>1 && $7 !~ /\*$/ {
        peer=$7;n=split(peer,a,":");port=a[n];sub(/:[^:]*$/,"",peer);gsub(/^\[|\]$/,"",peer)
        n=split($6,l,":");print "CONNECTED",peer,port,l[n],$3,$2 }'
}
ip_all() {
    ifconfig -a 2>/dev/null | awk '/^[^ \t].*: / {dev=$1;sub(/:$/,"",dev)}
        $1=="inet" {mask=$4;print $2"/mask="mask,dev,"IPv4"}
        $1=="inet6" {print $2"/"$4,dev,"IPv6"}'
}
info() {
    say "== $HOST at $(now_utc)"; os_name; uname -a
    say '== Addresses'; ifconfig -a
    say '== Routes'; netstat -rn
    say '== Neighbors'; arp -an; ndp -an 2>/dev/null
    say '== Listening sockets (firewall-owned)'; listen_accounts
    say '== Connected sockets (firewall-owned)'; sockstat -46 -c
    say '== Processes'; ps auxww
    say '== PF status'; pfctl -si
    say '== PF filter'; pfctl -vvsr
    say '== PF NAT'; pfctl -sn
    say '== PF states (includes routed client traffic)'; pfctl -ss
    say '== Modules'; kldstat
    say '== Services'; opn_native services
    say '== Storage'; df -h; mount
}
snapshot() {
    for ss_cmd in sha256 sockstat pfctl procstat stat find tar;do
        have "$ss_cmd" || { say "Required snapshot tool missing: $ss_cmd" >&2;return 1; }
    done
    say "# first30 OPNsense snapshot of $HOST at $(now_utc)"
    sed 's/^/PASSWD /' /etc/passwd
    awk -F: '$3==0 {print "UID0 "$1}' /etc/passwd
    if [ -r /etc/master.passwd ]; then
        awk -F: '$2=="" {print "NOPASSWORD "$1} {print $1,$2}' /etc/master.passwd |
        while read -r ss_n ss_h; do
            if [ "$ss_n" = NOPASSWORD ]; then say "NOPASSWORD $ss_h"; else printf 'PASSWORD %s %s\n' "$ss_n" "$(printf '%s' "$ss_h" | sha256 -q | cut -c1-16)"; fi
        done
    fi
    grep -E '^(wheel|admins|operator):' /etc/group | sed 's/^/GROUP /'
    for ss_f in /usr/local/etc/sudoers /usr/local/etc/sudoers.d/* /etc/sudoers /etc/crontab /var/cron/tabs/*; do
        [ -f "$ss_f" ] && [ ! -L "$ss_f" ] || continue
        case "$ss_f" in *sudo*) ss_tag=SUDO ;; *) ss_tag=CRON ;; esac
        grep -v -E '^[[:space:]]*(#|$)' "$ss_f" | sed "s|^|$ss_tag $ss_f: |"
    done
    # OPNsense configd actions, templates and MVC scripts are persistence-relevant.
    find /usr/local/opnsense/service/conf/actions.d /usr/local/opnsense/service/templates /usr/local/opnsense/scripts -xdev -type f -exec sha256 -r {} + 2>/dev/null | sed 's/^/BOOTSCRIPT /'
    # Do not emit raw password hashes or private keys in snapshots.
    awk -F: '$6 ~ /^\// {print $6}' /etc/passwd | sort -u | while read -r ss_home; do
        for ss_f in "$ss_home"/.ssh/authorized_keys*; do [ -f "$ss_f" ] && printf 'KEYS %s %s\n' "$(hash_file "$ss_f")" "$ss_f"; done
    done
    find /etc /usr/local/etc/rc.d /usr/local/etc/rc.syshook.d -xdev -type f \( -name '*.sh' -o -name 'sshd_config*' -o -path '/etc/pam.d/*' -o -path '/usr/local/etc/rc.syshook.d/*' \) -exec sha256 -r {} + 2>/dev/null | sed 's/^/BOOTSCRIPT /'
    for ss_f in /etc/rc.conf /etc/rc.conf.local /etc/rc.local /etc/loader.conf /boot/loader.conf /boot/loader.conf.local /etc/rc.start_packages /usr/local/etc/rc.conf.d/* /etc/profile /root/.profile /root/.cshrc /root/.tcshrc /etc/login.conf /etc/libmap.conf /etc/libmap.d/* /etc/hosts /etc/resolv.conf /usr/local/etc/ssh/sshd_config; do
        [ -f "$ss_f" ] && printf 'PROFILE %s %s\n' "$(hash_file "$ss_f")" "$ss_f"
    done
    sockstat -46 -l 2>/dev/null | awk 'NR>1 {print "LISTEN "$1" "$2" "$5" "$6}' | sort -u
    kldstat 2>/dev/null | awk 'NR>1 {print "MODULE "$NF}' | sort
    pfctl -sr 2>/dev/null | sed 's/^/FW /'
    pfctl -sn 2>/dev/null | sed 's/^/FWNAT /'
    pfctl -si 2>/dev/null | awk '/^Status:/ {print "FWSTATE "$2}'
    opn_native snapshot || return 1
    ss_svcfile="$VAULT/.first30.services.$$"
    opn_native services > "$ss_svcfile" || { rm -f "$ss_svcfile";return 1; }
    sed 's/^/RUNNING /' "$ss_svcfile";rm -f "$ss_svcfile"
    pkg info 2>/dev/null | sed 's/^/PKG /'
    find /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -xdev -type f -perm -4000 -print 2>/dev/null | sed 's/^/SUID /'
    locked_files | sed 's/^/LOCKED /'
    for ss_f in /usr/lib/pam_*.so* /usr/local/lib/pam_*.so*; do [ -f "$ss_f" ] && printf 'PAMMOD %s %s\n' "$(hash_file "$ss_f")" "$ss_f"; done
    for ss_k in kern.securelevel kern.coredump security.bsd.see_other_uids security.bsd.unprivileged_read_msgbuf; do sysctl "$ss_k" 2>/dev/null | sed 's/^/SWITCH /'; done
    # Sort stable content; processes and PF counters belong in info, not baseline.
}
changed_files() {
    find /conf /etc /root /home /usr/local/etc /usr/local/opnsense /usr/local/www /usr/local/bin /usr/local/sbin /var/cron /boot /bin /sbin /usr/bin /usr/sbin /tmp /var/tmp -xdev \
        \( -path "$VAULT" -o -path "${BAIT:-/nonexistent}" \) -prune -o -cnewer "$1" \( -type f -o -type l \) -exec stat -f '%c %Sc %Su %N' -t '%H:%M' {} + 2>/dev/null | sort -n | cut -d' ' -f2-
}

decoy_count() { if [ -f "$DECOYS" ];then awk 'END{print NR+0}' "$DECOYS";else say 0;fi; }

# All original hunt slots are retained in their original order.
learn() {
    case "$1" in
        last|base) l_c='diff <previous-or-baseline> <new-snapshot>'; l_w='separate new changes from the full day; compare with team notes' ;;
        files) l_c='find /conf /etc /root /usr/local/etc -cnewer <reference> -type f'; l_w='ctime detects metadata/content changes that simple mtime comparisons can miss' ;;
        self|preload) l_c='cat /etc/libmap.conf; ls /etc/libmap.d; procstat -v <pid>'; l_w='FreeBSD runtime linker configuration can redirect libraries; there is no Linux ld.so.preload' ;;
        rat|procs|exe|mem|kthread) l_c='ps auxww; procstat -b -a; pkg which <path>'; l_w='map a process to its actual executable; base-OS files may legitimately be outside pkg ownership' ;;
        svc|init|hooks) l_c='ls -la /usr/local/etc/rc.d /usr/local/etc/rc.syshook.d; cat /etc/rc.conf.local'; l_w='OPNsense rc scripts, syshook and configd event hooks can restart a removed implant' ;;
        shells|sniff|spam) l_c='procstat -f -a; sockstat -46; who'; l_w='network-connected shell descriptors and BPF devices need a process owner and an explanation' ;;
        rootkit|trap) l_c='ps -axo pid=; procstat -b -a; mount; kldstat'; l_w='compare views, allowing for process exits, legitimate mounts and kernel visibility restrictions' ;;
        pam|pam2) l_c='grep -n -E "pam_exec|auth.*sufficient.*pam_permit" /etc/pam.d/*'; l_w='authentication rules can execute a helper or allow a login without the intended password check' ;;
        pkg) l_c='pkg check -s -a'; l_w='compare package files with the local package database; this is not an independent trusted reference' ;;
        sudo|polkit|accounts|passhash) l_c='cat /etc/passwd; pw groupshow wheel; cat /usr/local/etc/sudoers'; l_w='OPNsense admin and root normally both have UID 0; hashes belong in master.passwd, not public passwd' ;;
        keys|sshd|sshmatch) l_c='sshd -T; cat /root/.ssh/authorized_keys; grep -n -i Match /usr/local/etc/ssh/sshd_config'; l_w='authorized keys and per-user SSH rules survive a password change' ;;
        logins|logs|bait|decoy) l_c='who; last -n 20; tail -n 40 /var/log/auth.log; stat -f "%a %N" <bait>'; l_w='logins are evidence; atime alone is only a hint and may not change on noatime filesystems' ;;
        jobs|shellinit) l_c='cat /etc/crontab; ls /var/cron/tabs; cat /root/.cshrc /root/.profile'; l_w='cron and shell startup files can steal input or recreate an implant' ;;
        tamper) l_c='ls -lo <path>; stat -f "%Sf %N" <path>'; l_w='FreeBSD uchg/schg/uappnd/sappnd flags can prevent edits; generated config files must stay writable' ;;
        c2|udp) l_c='sockstat -46 -c; ifconfig -a; pfctl -ss'; l_w='sockstat shows firewall-owned sockets; PF states also contain ordinary traffic routed for clients' ;;
        ips|plumbing|domain) l_c='ifconfig -a; netstat -rn; cat /etc/resolv.conf'; l_w='map interfaces, VIPs, DHCP/DNS, VPNs, HA and external auth before changing shared dependencies' ;;
        clock) l_c='date -u; ntpq -pn'; l_w='clock drift can break certificate and domain authentication checks' ;;
        web|temp|ransom) l_c='pkg check -s -a; find /usr/local/www /tmp /var/tmp -type f -mmin -30'; l_w='OPNsense PHP normally executes commands; review unexpected files and obfuscation in context' ;;
        trip) l_c='tail /var/log/filter.log; pfctl -vvsr'; l_w='the tripwire logs blocks to unused firewall-local TCP ports; log tracker IDs identify the rules' ;;
        audit) l_c='sysctl kern.features.audit; service auditd onestatus; cat /etc/security/audit_control'; l_w='FreeBSD BSM is different from Linux auditctl and has no equivalent immutable rules lock here' ;;
        mac) l_c='sysctl kern.securelevel; kldstat'; l_w='FreeBSD MAC policy and file flags replace Linux SELinux/AppArmor-specific checks' ;;
        ci|k8s|k8s2|db|shares) l_c='ps auxww; jls; sockstat -46 -l'; l_w='optional application checks apply only when those programs actually exist on this firewall' ;;
        bugs) l_c='cat /etc/version; pkg audit -q'; l_w='use the installed release and an existing vulnerability database; do not infer Linux CVEs from FreeBSD version numbers' ;;
        *) l_c='sh first30-opnsense.sh help'; l_w='review the matching OPNsense service and saved baseline' ;;
    esac
    say "  [learn] by hand: $l_c"
    say "  [learn] why: $l_w"
}
review_matches() {
    rm_tag=$1; rm_title=$2; rm_pattern=$3; shift 3
    sec "$rm_tag" "$rm_title"
    rm_out=$(grep -n -I -E "$rm_pattern" "$@" 2>/dev/null | grep -v -E '^[^:]*:[0-9]+:[[:space:]]*#' | head -30)
    if [ -n "$rm_out" ]; then say "$rm_out"; flag; nxt 'Review each match, its package owner and the team packet before changing it.'
    else say '  No pattern matches in the existing readable files. This check is heuristic.'; fi
}
chk_self() {
    sec self 'Trust of the tools running this hunt (T1574.006)'
    say '  Commands may be fooled after root/kernel compromise. A local baseline is not an independent trust anchor.'
    ls -l /etc/libmap.conf /etc/libmap.d 2>/dev/null
    [ ! -s /etc/libmap.conf ] || { say '  Nonempty libmap.conf: compare with the platform baseline.'; flag; }
    sysctl kern.securelevel 2>/dev/null
}
chk_trap() {
    sec trap 'Planted links and mounts over sensitive paths (T1564, T1574)'
    mount | grep -E ' on /(etc|conf|usr/local|root)(/| )' | head -20
    for ct in /etc/passwd /etc/master.passwd /etc/group /usr/local/etc/ssh/sshd_config; do
        [ ! -L "$ct" ] || { say "  REVIEW: $ct -> $(readlink "$ct")"; flag; }
    done
    # /conf can legitimately be a link to the persistent partition.
    say '  /conf and RAM-disk mounts can be normal OPNsense layout. Compare with the first snapshot.'
}
chk_clock() { sec clock 'Clock and synchronization (authentication dependency)'; date -u; if have ntpq; then tmo 8 ntpq -pn; else say '  NTP query tool unavailable; check Services > Network Time > Status.'; fi; }
chk_ips() { sec ips 'Every interface and address, including aliases and VIPs (T1090, T1557)'; ip_all; opn_native config virtualip; }
chk_rat() {
    sec rat 'Remote access agents and tunnels (T1219)'
    cr=$(ps -axo pid=,user=,command= | grep -E -i 'meshagent|anydesk|rustdesk|teamviewer|tailscaled|zerotier|x11vnc|frpc|chisel|ligolo|ngrok|rathole' | grep -v -E 'first30|grep -E' | head -20)
    if [ -n "$cr" ]; then say "$cr"; flag; nxt 'Establish whether this is event/team management software.'; else say '  No listed agent names; renamed agents require the remaining checks.'; fi
}
chk_udp() {
    sec udp 'UDP sockets, VPN/tunnel devices and SSH forwarding (T1095, T1572)'
    sockstat -46 -P udp 2>/dev/null | head -35
    ifconfig -a | grep -E '^([a-zA-Z]*tun|gre|gif|wg|ovpn|ipsec|vxlan|enc)[0-9]'
    ps -axo pid=,command= | grep -E 'ssh .*-[^ ]*[RLD]|socat|chisel|ligolo' | grep -v 'grep -E' | head -15
    say '  VPNs and routing tunnels are normal here; compare with the packet and saved VPN configuration.'
}
chk_exe() {
    sec exe 'Executables in temporary or hidden paths (T1036, T1105)'
    ce=$(awk '$2 ~ /^\/tmp\// || $2 ~ /^\/var\/tmp\// || $2 ~ /\/\.[^/]/ {print}' "$PTAB")
    if [ -n "$ce" ]; then say "$ce"; flag; nxt 'Save evidence with evidence pid:NUMBER, then inspect startup references.'; else say '  No mapped executable paths matched this heuristic.'; fi
}
chk_procs() {
    sec procs 'Executable ownership (T1036.005)'
    cp_count=0
    while read -r cp_pid cp_path; do
        [ -n "$cp_path" ] || continue
        from_package "$cp_path"; cp_rc=$?
        if [ "$cp_rc" = 1 ]; then say "  REVIEW pid $cp_pid: $cp_path has no pkg owner"; cp_count=$((cp_count+1)); fi
    done < "$PTAB" > "$VAULT/.first30.procs.$$"
    if [ -s "$VAULT/.first30.procs.$$" ]; then head -40 "$VAULT/.first30.procs.$$"; flag; else say '  No unowned non-base executable paths found. Unpackaged base-OS files are not proof of compromise.'; fi
}
chk_mem() {
    sec mem 'Executable mappings and unavailable/deleted program paths (T1620)'
    cm=$(awk '{print $1,$2}' "$PTAB" | while read -r cm_p cm_f; do [ -e "$cm_f" ] || say "  pid $cm_p: mapped path missing: $cm_f"; done)
    if [ -n "$cm" ]; then say "$cm"; flag; else say '  No missing mapped paths in procstat binary output.'; fi
    say '  Linux memfd and /proc/PID/exe are absent. Inspect procstat -v PID; this does not establish memory is clean.'
}
chk_svc() { sec svc 'Configured services and rc.d startup files (T1543, T1547)'; opn_native services; ls -lo /usr/local/etc/rc.d 2>/dev/null | head -35; }
chk_kthread() {
    sec kthread 'Kernel-thread names used by user processes (T1036.005)'
    ck=$(ps -axo pid=,comm= | awk '$2 ~ /^\[/ {print $1}' | while read -r ck_p; do ck_path=$(proc_path "$ck_p"); [ -n "$ck_path" ] && say "  pid $ck_p has a bracketed name but maps to $ck_path"; done)
    if [ -n "$ck" ]; then say "$ck"; flag; else say '  No bracketed-name process with a reported userspace executable.'; fi
}
chk_shells() {
    sec shells 'Socket-backed standard input/output (T1059.004)'
    cs=$(procstat -f -a 2>/dev/null | awk 'NR>1 && ($3=="0"||$3=="1"||$3=="2") && $4=="s" {print}' | head -25)
    if [ -n "$cs" ]; then say "$cs"; flag; nxt 'Correlate PID, executable, parent and sockstat. Some services legitimately use sockets for standard I/O.'; else say '  No socket-backed stdio in the procstat view.'; fi
}
chk_spam() { sec spam 'Terminal writers and tracing (T1056, T1113)'; ps -axo pid=,user=,command= | grep -E '(^|/)(wall|write|ktrace|truss|dtrace)( |$)' | grep -v 'grep -E' | head -20; say '  Root can write directly to terminals despite mesg permissions.'; }
chk_sniff() {
    sec sniff 'Packet readers and BPF devices (T1040, T1205.002)'
    sn=$(procstat -f -a 2>/dev/null | grep -E '/dev/bpf|/dev/netmap' | head -25)
    if [ -n "$sn" ]; then say "$sn"; flag; say '  DHCP, packet capture and IDS packages may legitimately hold these devices.'; else say '  No reported BPF/netmap device descriptors; other capture methods remain possible.'; fi
}
chk_preload() { review_matches preload 'Runtime linker and service environment hooks (T1574.006)' 'LD_PRELOAD|LD_LIBRARY_PATH|LD_32_PRELOAD|LD_32_LIBRARY_PATH|^[^#[:space:]]' /etc/libmap.conf /etc/libmap.d/* /etc/rc.conf.local /etc/login.conf; }
chk_pam() { review_matches pam 'PAM command helpers (T1556.003)' 'pam_exec|pam_python|pam_script' /etc/pam.d/* /usr/local/etc/pam.d/*; }
chk_pam2() { review_matches pam2 'Authentication bypass hints in PAM (T1556.003)' '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_permit|pam_exec.*expose_authtok' /etc/pam.d/* /usr/local/etc/pam.d/*; }
chk_pkg() {
    sec pkg 'Package checksums and saved critical-file hashes (T1554)'
    cp=$(verify_pkgs)
    if [ -n "$cp" ]; then say "$cp"; flag; nxt 'Separate legitimate updates/generated files from unexpected changes. Use native OPNsense recovery/package tools.'; else say '  No mismatches reported by the available local checks; package metadata itself is not trusted off-host evidence.'; fi
}
chk_sudo() { review_matches sudo 'Root delegation rules (T1548.003)' 'NOPASSWD|ALL[[:space:]]*=[[:space:]]*\(ALL|!authenticate|^[[:space:]]*[^#].*ALL' /usr/local/etc/sudoers /usr/local/etc/sudoers.d/* /etc/sudoers; }
chk_polkit() {
    sec polkit 'Polkit and privilege helpers (T1548)'
    if have pkexec; then pkexec --version; say '  Optional polkit installed: inspect /usr/local/etc/polkit-1 and package checksums.'; else say '  SKIP: OPNsense has no standard polkit authorization layer; review sudo and System > Access > Users privileges instead.'; fi
}
chk_accounts() {
    sec accounts 'OPNsense managed users, OS accounts and effective local-group privileges (T1078, T1136)'
    awk -F: '$3==0 {print "  OS UID0: "$1}' /etc/passwd
    say '  root is the primary built-in administrator. Other administrators normally have distinct UIDs; a GUI-only user can have no OS login entry.'
    opn_native accounts
    say '  OPNsense integrated authentication may legitimately use * in the OS password field; the saved user password is managed separately.'
}
chk_passhash() {
    sec passhash 'Public account database exposing password hashes (T1003, T1098)'
    ph=$(awk -F: '$2!="*" && $2!="x" && $2!="!" {print "  REVIEW "$1": "($2==""?"empty public password field":"non-placeholder public password field")}' /etc/passwd)
    if [ -n "$ph" ]; then say "$ph"; flag; else say '  Public passwd contains only placeholders. FreeBSD password hashes are in master.passwd and pwd databases.'; fi
}
chk_shares() {
    sec shares 'Optional file-sharing exports (T1021, T1222)'
    if [ -s /etc/exports ]; then grep -v -E '^[[:space:]]*(#|$)' /etc/exports; flag; fi
    if have testparm; then tmo 10 testparm -s 2>/dev/null | head -60; else say '  SKIP Samba: testparm is absent; OPNsense is not normally a file server.'; fi
}
chk_keys() {
    sec keys 'Authorized keys in homes and System > Access > Users (T1098.004)'
    awk -F: '$6 ~ /^\// {print $6}' /etc/passwd | sort -u | while read -r kh; do
        for kf in "$kh"/.ssh/authorized_keys*; do [ -f "$kf" ] && say "  $kf: $(grep -c -v -E '^[[:space:]]*(#|$)' "$kf") key lines, sha256 $(hash_file "$kf")"; done
    done
    say '  Check configured fingerprints with keys. Menu 31 disables or restores individual saved entries.'
}
chk_sshd() {
    sec sshd 'Effective SSH settings (T1078, T1098)'
    sb=$(find_sshd) || { say '  SSH daemon binary unavailable.'; return; }
    "$sb" -T 2>/dev/null | grep -E '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|authorizedkeysfile|authorizedkeyscommand|trustedusercakeys|permitemptypasswords|permituserenvironment|allowusers|denyusers) '
    say '  Check the effective OPNsense root-login policy. PermitRootLogin applies to all UID-0 aliases; named nonzero-UID administrators are distinct.'
}
ssh_cfg_files() {
    sf=$(find_cfg) || return 1; say "$sf"
    awk 'tolower($1)=="include" {for(i=2;i<=NF;i++)print $i}' "$sf" | while read -r sp; do case "$sp" in /*) ;; *) sp="/usr/local/etc/ssh/$sp" ;; esac; for si in $sp; do [ -f "$si" ] && say "$si"; done; done
}
chk_sshmatch() { sec sshmatch 'Per-user/per-address SSH Match rules (T1098.004)'; ssh_cfg_files | while read -r sm; do grep -n -i -A 8 '^[[:space:]]*Match[[:space:]]' "$sm"; done; say '  Evaluate with sshd -T -C user=NAME,host=HOST,addr=IP. Nested includes may need manual review.'; }
chk_logins() { sec logins 'Current and recent logins (T1078, T1110)'; who; last -n 15 2>/dev/null; auth_log | grep -E 'Accepted|Failed|Invalid user|authentication failure' | tail -20; }
domain_detect() { DOM=$(opn_native authservers 2>/dev/null | sed -n 's/.*"ldap_basedn": "\([^"]*\)".*/\1/p' | head -1 | sed 's/[Dd][Cc]=//g; s/,/./g'); }
domain_dcs() { opn_native authservers 2>/dev/null | sed -n 's/.*"host": "\([^"]*\)".*/\1/p' | head -5; }
chk_domain() {
    sec domain 'External authentication servers and domain dependencies (T1078, T1556)'
    opn_native authservers
    say '  OPNsense normally binds to LDAP/RADIUS instead of running an sssd/realm machine join.'
    for dd in $(domain_dcs); do
        say "  Server $dd (TCP tests do not validate a bind or certificate):"
        for dp in 389 636; do if tcp_ok "$dd" "$dp"; then say "    TCP $dp reachable"; else say "    TCP $dp not reachable (may be unused)"; fi; done
    done
    say '  Use System > Access > Tester for a deliberate login test; avoid repeated failed binds.'
}
chk_jobs() { review_matches jobs 'Scheduled jobs and cron persistence (T1053.003)' "$JOBS_RE" /etc/crontab /var/cron/tabs/*; }
init_files() { find /usr/local/etc/rc.d /usr/local/etc/rc.syshook.d /usr/local/etc/devd /etc/devd -type f 2>/dev/null; for if_f in /etc/rc.local /etc/rc.conf.local /etc/devd.conf /boot/loader.conf.local; do [ -f "$if_f" ] && say "$if_f"; done; }
chk_init() { sec init 'OPNsense startup scripts and rc settings (T1037, T1547)'; init_files | while read -r it; do grep -n -E "$JOBS_RE" "$it" 2>/dev/null | sed "s|^|$it:|"; done | head -35; }
chk_hooks() {
    sec hooks 'OPNsense syshook, configd actions and scheduled model jobs (T1546)'
    for oh_root in /usr/local/etc/rc.syshook.d /usr/local/opnsense/service/conf/actions.d; do
        find "$oh_root" -type f 2>/dev/null | while IFS= read -r oh; do
            grep -n -E "$JOBS_RE" "$oh" 2>/dev/null | sed "s|^|$oh:|"
        done | head -35
    done
    opn_native config OPNsense/cron
    say '  Review unexpected executable hooks even when their filenames have no .sh extension. Native configd actions can legitimately execute commands.'
}
chk_shellinit() { review_matches shellinit 'Shell startup interception (T1546.004, T1056)' "$JOBS_RE|alias[[:space:]]+(sudo|su|ssh)|function[[:space:]]+(sudo|su|ssh)" /etc/profile /etc/csh.cshrc /etc/csh.login /root/.profile /root/.cshrc /root/.tcshrc /home/*/.profile /home/*/.cshrc; }
chk_tamper() { sec tamper 'Immutable/append-only flags (T1222)'; tf=$(locked_files); if [ -n "$tf" ]; then say "$tf"; flag; nxt 'Inspect ls -lo; do not lock generated OPNsense config files or clear flags without understanding their owner.'; else say '  No matching flags reported in the selected paths.'; fi; }
chk_web() {
    sec web 'GUI/PHP content and obfuscation hints (T1505.003)'
    wo=$(tmo 20 grep -r -n -I -E 'eval[[:space:]]*\([[:space:]]*(base64_decode|gzinflate)|assert[[:space:]]*\([[:space:]]*\$_(GET|POST|REQUEST)|system[[:space:]]*\([[:space:]]*\$_(GET|POST|REQUEST)' /usr/local/www /usr/local/opnsense/mvc/app/controllers 2>/dev/null | head -20)
    if [ -n "$wo" ]; then say "$wo"; flag; else say '  No selected obfuscation/direct-input execution patterns found.'; fi
    say '  Legitimate OPNsense pages execute OS commands. A shell_exec() match alone is not a web-shell finding.'
}
chk_temp() { sec temp 'Recent temporary files (T1105, T1564.001)'; find /tmp /var/tmp -xdev -type f -mmin -30 -exec ls -ld {} + 2>/dev/null | head -35; say '  Runtime PHP, DHCP, VPN and filter-generation files are normal; correlate with process paths.'; }
chk_rootkit() {
    sec rootkit 'Process views and kernel modules (T1014)'
    kldstat
    say '  ps and procstat both use kernel interfaces; agreement does not rule out a rootkit.'
    say '  Linux /proc, /sys/module and eBPF consistency checks do not apply to this platform.'
}
chk_logs() {
    sec logs 'OPNsense component logs and latest.log targets (T1070.002)'
    for lf in /var/log/audit/latest.log /var/log/system/latest.log /var/log/filter/latest.log /var/log/lighttpd/latest.log /var/log/resolver/latest.log /var/log/backend/latest.log; do
        if [ -L "$lf" ]; then
            lr=$(realpath "$lf" 2>/dev/null || :)
            case "$lr" in /var/log/*) say "  normal component-log link: $lf -> $lr" ;; *) say "  REVIEW log target: $lf";flag ;; esac
        elif [ -f "$lf" ]; then stat -f '  %N: %z bytes, modified %Sm' "$lf"
        else say "  Unavailable: $lf (version/service layout may differ)"; fi
    done
    say '  Rotation and normal latest.log links are expected. Compare remote syslog and available component logs.'
}
chk_mac() { sec mac 'FreeBSD security policy (T1562.001)'; sysctl kern.securelevel security.bsd.see_other_uids security.bsd.unprivileged_read_msgbuf 2>/dev/null; kldstat | grep -E 'mac_|audit'; say '  Linux SELinux/AppArmor checks do not apply.'; }
chk_ci() { sec ci 'Optional runners, jails and automation agents (T1059, T1610)'; ps -axo pid=,user=,command= | grep -E -i 'gitlab-runner|forgejo-runner|act_runner|jenkins|buildkite|github.*runner' | grep -v 'grep -E' | head -15; if have jls; then jls; else say '  Jail inspection tool unavailable.'; fi; }
chk_k8s() { sec k8s 'Optional Kubernetes workloads (T1610)'; if have kubectl; then tmo 12 kubectl get pods,cronjobs,daemonsets -A; else say '  SKIP: no Kubernetes client on this firewall.'; fi; }
chk_k8s2() { sec k8s2 'Optional Kubernetes admission/persistence (T1546, T1610)'; if have kubectl; then tmo 12 kubectl get mutatingwebhookconfigurations,validatingwebhookconfigurations,clusterrolebindings; else say '  SKIP: no Kubernetes client; Linux k3s manifest paths do not apply.'; fi; }
chk_db() { sec db 'Optional database services (T1505)'; dbp=$(ps -axo pid=,user=,command= | grep -E 'mysqld|mariadbd|postgres|mongod|redis-server' | grep -v 'grep -E' | head -15); if [ -n "$dbp" ]; then say "$dbp"; say '  Review its native accounts, UDFs, extensions and jobs with its owner. No automatic database login attempted.'; else say '  SKIP: no matching database process (OPNsense packages may use local SQLite files).'; fi; }
chk_ransom() { sec ransom 'Ransom extensions and notes (T1486)'; find /root /home /usr/local/www -xdev -path "$VAULT" -prune -o -type f \( -name '*.locked' -o -name '*.encrypted' -o -iname '*ransom*' -o -iname '*decrypt*readme*' \) -print 2>/dev/null | head -30; }
chk_bait() {
    [ -n "$BAIT" ] || return 0
    sec bait 'Bait file and attempted fake login (T1552.001)'
    say "  $BAIT (fake account $BAITUSER; no real account was created)"
    if [ ! -e "$BAIT" ]; then say '  Bait is missing.'; flag; fi
    bh=$(auth_log | grep -F -w -e "$BAITUSER" | tail -6)
    if [ -n "$bh" ]; then say "$bh"; flag; else say '  No recorded bait-login attempt in the available auth logs.'; fi
}
chk_bugs() {
    sec bugs 'Release, local advisories and loose settings (T1190, T1068)'
    os_name; ssh -V 2>&1
    if [ -f /var/db/pkg/vuln.xml ] || [ -f /var/db/pkg/vuln.xml.bz2 ]; then tmo 20 pkg audit -q 2>&1
    else say '  Local vulnerability database unavailable. Check this exact CE/Plus release against Netgate advisories; no update/fetch is automatic.'; fi
    say '  Version strings can include vendor backports. No Linux CVE range is applied to FreeBSD.'
    opn_native config system/ssh
}
audit_check() {
    sec audit 'FreeBSD BSM audit capability and status (T1562.001)'
    sysctl kern.features.audit 2>/dev/null || say '  Kernel audit feature not exposed.'
    if [ -x /etc/rc.d/auditd ]; then /etc/rc.d/auditd onestatus 2>&1; else say '  BSM audit service is not shipped here.'; fi
    [ ! -f /etc/security/audit_control ] || grep -v -E '^[[:space:]]*(#|$)' /etc/security/audit_control
    say '  No Linux auditctl watch/immutable-lock equivalent is claimed. Keep OPNsense auth/filter/system logs and remote syslog.'
}
bait_hits() { return 0; } # No false attribution from an unavailable Linux ausearch log.
decoy_atime() { stat -f %a "$1" 2>/dev/null; }
chk_trip() { [ -s "$VAULT/trip-trackers.txt" ] || return 0; sec trip 'Tripwire hits to unused firewall-local ports (T1046)'; trip_hits; }
chk_plumbing() {
    sec plumbing 'Shared OPNsense plumbing: inspect BEFORE changing credentials or policy'
    say '  Review root, named admins, SSH keys, MFA/API keys, LDAP/RADIUS, VPNs, HA, gateways, NAT, DNS/DHCP and plugins.'
    say '  Preserve forwarding and scored service dependencies. Do not apply host-only IP-forwarding-disable advice to a router.'
    opn_native authservers; say '  Native services:';opn_native services
    say '  HA summary (secrets redacted):';opn_native config hasync
    say '  Interfaces:';ip_all
}

recon_body() {
    NOW_SNAP="$VAULT/snapshot_${HOST}_$TS.txt"
    proc_table || return 1
    snapshot > "$NOW_SNAP" 2> "$VAULT/snapshot_${HOST}_$TS.err" || { say "Snapshot failed. No baseline was saved; inspect its .err file."; return 1; }
    info > "$VAULT/info_${HOST}_$TS.txt" 2>&1
    packages > "$VAULT/packages_${HOST}_$TS.txt" 2>&1
    if [ -f "$BASE" ]; then say "Baseline already exists, kept: $BASE"
    else cp "$NOW_SNAP" "$BASE" || return 1; save_md5sums; autonote "made baseline (seal $(seal "$BASE"))"; fi
    say "Baseline seal: $(seal "$BASE") <- WRITE THIS ON PAPER with the box name"
    say "== $(os_name)"; ip_all; listen_accounts
    chk_self; chk_plumbing; every_check; summary
    say ''
    say '== Your first 30 minutes (same sequence as the source, adapted for a router)'
    say '  1. Record the baseline seal and preserve the backup.'
    say '  2. Coordinate account password changes through System > Access > Users/native tools; log the changes.'
    say '  3. Review each finding with your lead and keep scored traffic working.'
    say '  4. Stop terminal spam: sh first30-opnsense.sh quiet'
    say '  5. Optional bait: sh first30-opnsense.sh bait /root/<team-only-name>'
    say '  6. Inspect FreeBSD audit/logging support: sh first30-opnsense.sh auditd (no Linux immutable lock).'
    say '  7. Look for C2: sh first30-opnsense.sh c2 (firewall-owned sockets).'
    say '  8. Hunt every 30 minutes: sh first30-opnsense.sh hunt'
    say '  Protect scorer/support/jump-host addresses first. SOS stays at menu S.'
    say "Full details: $VAULT/info_${HOST}_$TS.txt"
}
add_path() {
    [ -e "/$1" ] || [ -L "/$1" ] || return 1
    kb=$(du -sk "/$1" 2>/dev/null | awk '{print $1}');kb=${kb:-0}
    if [ "$kb" -gt $((MAXMB*1024)) ]; then say "  skipped /$1 ($((kb/1024)) MB, over MAXMB=$MAXMB)"; return 1; fi
    TOTALKB=$((TOTALKB+kb));return 0
}
do_backup() {
    need_root; TOTALKB=0; start=$(date +%s)
    opn_native config-backup || return 1
    set --
    for bp in conf/config.xml conf/backup etc home usr/local/etc usr/local/www usr/local/opnsense var/cron/tabs; do add_path "$bp" && set -- "$@" "$bp"; done
    for bp in /root/* /root/.[!.]* /root/..?*; do
        [ -e "$bp" ] || [ -L "$bp" ] || continue
        case "$bp" in "$VAULT"|"$VAULT"/*) continue ;; esac
        add_path "${bp#/}" && set -- "$@" "${bp#/}"
    done
    [ "$#" -gt 0 ] || { say 'Nothing to back up.'; return 1; }
    av=$(df -Pk "$VAULT" | awk 'END {print $4}')
    case "$av" in ''|*[!0-9]*) say 'Cannot establish free disk space.'; return 1 ;; esac
    [ "$TOTALKB" -le $((av/2)) ] || { say 'Backup would consume over half the free space; reduce MAXMB.'; return 1; }
    out="$VAULT/backup_${HOST}_$TS.tgz";err="$out.err"
    be="$VAULT/.first30.excludes.$$"
    printf '%s\n' "${VAULT#/}" > "$be"
    [ -z "$BAIT" ] || printf '%s\n' "${BAIT#/}" >> "$be"
    if [ -s "$DECOYS" ]; then awk '{sub(/^\//,"",$1);print $1}' "$DECOYS" >> "$be"; fi
    say "Backing up: $*"
    tar -czf "$out" -X "$be" -C / "$@" 2> "$err"; br=$?
    rm -f "$be"
    [ -s "$out" ] || { say "Backup failed. Inspect $err"; return 1; }
    sha256 -r "$out" > "$out.sha256";chmod 600 "$out" "$out.sha256" "$err"
    say "Backup: $out ($(du -k "$out" | awk '{print $1}') KB), $(($(date +%s)-start)) seconds, tar exit $br"
    if [ "$br" -ne 0 ]; then say 'Archive may be incomplete. Review its error log before relying on it.'; fi
    fw_backup || return 1
    ( do_kit )
    decoy_rearm
    autonote "backup $out (tar exit $br)"
    return "$br"
}
fw_backup() {
    fb="$VAULT/firewall_$TS"
    opn_native fw-backup "$TS" || return 1
    pfctl -sr > "$fb.pf.txt" 2> "$fb.pf.err"
    pfctl -sn > "$fb.nat.txt" 2>&1
    chmod 600 "$fb".*
    say "Firewall legacy/MVC firewall snapshot: $fb.json"
}
do_recovery() {
    # The launcher's output sanitizer owns stdout. Only stdin is a TTY.
    [ -t 0 ] || { say 'Use an interactive terminal.'; return 1; }
    saved_echo=$(stty -g </dev/tty) || return 1
    trap 'stty "$saved_echo" </dev/tty 2>/dev/null || :' 0
    trap 'exit 130' INT
    trap 'exit 143' HUP TERM
    opn_native recovery
}

# Menu 32 publishes only fully authenticated plaintext copies. Keep the
# original defaults in 19/27 unless the operator selects a different source.
recovery_source() {
    recovered_source=$1
    ext=$2
    if [ -d "$VAULT/recovery" ]; then
        [ ! -L "$VAULT/recovery" ] && [ "$(stat -f '%u:%Lp' "$VAULT/recovery")" = '0:700' ] || {
            say 'Unsafe recovery directory. Check its owner and permissions.'
            return 1
        }
    fi
    set --
    for item in "$VAULT"/recovery/????????-??????-????????."$ext"; do
        [ -f "$item" ] && [ ! -L "$item" ] || continue
        printf '%s\n' "${item##*/}" | grep -Eq '^[0-9]{8}-[0-9]{6}-[a-f0-9]{8}\.(tgz|json)$' || continue
        [ "$(stat -f '%u:%Lp:%l' "$item")" = '0:600:1' ] || continue
        set -- "$@" "$item"
    done
    [ "$#" -gt 0 ] || return 0
    say "0  Original selection: ${recovered_source:-none}"
    ri=0
    for item in "$@"; do ri=$((ri+1)); say "$ri  Recovered: ${item##*/}"; done
    ask 'Choose a source (Enter = original, q = cancel):'
    case "$ANS" in ''|0) return 0 ;; *[!0-9]*) return 1 ;; esac
    ri=0
    for item in "$@"; do
        ri=$((ri+1))
        if [ "$ri" = "$ANS" ]; then recovered_source=$item; return 0; fi
    done
    return 1
}
do_fwrestore() {
    need_root
    fr=$(ls -1t "$VAULT"/firewall_*.json 2>/dev/null | head -1)
    recovery_source "$fr" json || return 1
    fr=$recovered_source
    [ -n "$fr" ] || { say 'No saved firewall configuration. Run backup first.'; return 1; }
    say "Restore legacy filter/NAT/aliases and the OPNsense/Firewall model subtree from $fr. Other models and system settings are preserved."
    say 'This can affect all routed service traffic; the kit requests no blanket state flush; native reload behavior still applies. Keep console access.'
    yes_ask 'Restore these sections and reload the native OPNsense ruleset?' || return 0
    if opn_native fw-restore "$fr"; then autonote "restored firewall sections from $fr"; remind 'Verify every scored service and fresh management login after firewall restore'; else return 1; fi
}
do_kit() {
    need_root
    kt="$VAULT/kit_$HOST.tgz"
    if [ -f "$kt" ] && [ "${1:-}" != again ]; then say "Rebuild kit already exists, kept: $kt"; return 0; fi
    [ "${1:-}" != again ] || yes_ask 'Replace the previous rebuild kit with current program files?' || return 0
    kl="$VAULT/.first30.kit.$$";: > "$kl"
    proc_table || return 1
    sockstat -46 -l 2>/dev/null | awk 'NR>1 && $3 ~ /^[0-9]+$/ {print $3}' | sort -u |
    while read -r kp; do
        kx=$(awk -v p="$kp" '$1==p {print $2;exit}' "$PTAB")
        [ -f "$kx" ] || continue
        printf '%s\n' "${kx#/}"
        # Shared libraries used by the selected live listener.
        procstat -v "$kp" 2>/dev/null | awk '$NF ~ /^\// {print $NF}' | sort -u |
        while read -r kf; do [ -f "$kf" ] && printf '%s\n' "${kf#/}"; done
    done >> "$kl"
    for kf in /sbin/pfctl /usr/local/etc/inc/filter.inc /usr/local/etc/inc/auth.inc /usr/local/bin/php; do [ -f "$kf" ] && printf '%s\n' "${kf#/}" >> "$kl"; done
    kldstat 2>/dev/null | awk 'NR>1 {print $NF}' | while read -r km;do
        case "$km" in *[!A-Za-z0-9_.-]*) continue ;; esac
        for kd in /boot/kernel /boot/modules;do [ ! -f "$kd/$km" ] || printf '%s\n' "${kd#/}/$km" >> "$kl";done
    done
    sort -u "$kl" -o "$kl"
    kkb=0
    while read -r kf; do
        ks=$(stat -f %z "/$kf" 2>/dev/null);case "$ks" in ''|*[!0-9]*) continue ;; esac
        kkb=$((kkb+(ks+1023)/1024))
    done < "$kl"
    kav=$(df -Pk "$VAULT" | awk 'END {print $4}')
    if [ "$kkb" -gt 400000 ] || [ "$kkb" -gt $((kav/3)) ]; then say 'Rebuild kit too large for the free-space budget; not made.'; return 1; fi
    if tar -czf "$kt" --no-recursion -C / -T "$kl" 2> "$kt.err" && [ -s "$kt" ]; then
        sha256 -r "$kt" > "$kt.sha256"; chmod 600 "$kt" "$kt.sha256" "$kt.err"
        say "Rebuild reference kit: $kt ($(wc -l < "$kl") files)"
        say '  This is a selected executable/library reference, not a bootable OPNsense image or a guaranteed driver backup.'
        say '  Recover critical platform binaries with native reinstall/backup tools. Do not overlay the whole OS blindly.'
    else say "Could not build the reference kit; inspect $kt.err"; return 1; fi
}
do_c2() {
    need_root; proc_table || return 1
    LPORTS=$(listen_ports)
    sec c2 'Programs with outbound connections owned by this firewall (T1071)'
    say '  These are firewall-owned sockets. pfctl -ss also shows client traffic routed through the firewall.'
    c2_rows
    say '== Who keeps calling out? Watching for 30 seconds...'
    samples="$VAULT/.c2samples.$$";: > "$samples"; i=0
    while [ "$i" -lt 6 ]; do outbound | awk -v s="$i" '{print s,$1 ":" $2,$3,$4,$5}' >> "$samples";i=$((i+1));[ "$i" -ge 6 ] || sleep 5; done
    out=$(awk '{k=$2" "$3" "$4;c=k" "$5;if($1==0){first[c]=1;next}if(c in first || c in seen)next;seen[c]=1;n[k]++} END{for(k in n)if(n[k]>=3)print n[k],k}' "$samples" | sort -rn)
    if [ -n "$out" ]; then say "$out";say '  Repeated new tuples are a review hint; this sampling is not a packet capture.';else say '  No peer met the repeated-new-tuple threshold.';fi
    rm -f "$samples"
    say 'Save evidence pid:NUMBER, record the peer/time, then block only a confirmed target.'
}
safety_guard() {
    sg=$1
    valid_ip "$sg" || { say "Invalid IP/CIDR: $sg"; return 1; }
    case "$sg" in */0|0.*|127.*|::|::1|::1/128) say 'Refusing an unrestricted/loopback target.'; return 1 ;; esac
    if is_protected "$sg"; then say "Protected source overlaps $sg; refusing.";return 1;fi
    sg_keepers="$(printf '%s\n' "${SSH_CLIENT:-} ${SSH_CONNECTION:-}" | awk '{print $1}') $(ifconfig -a | awk '$1=="inet"||$1=="inet6" {sub(/%.*/,"",$2);print $2}') $(netstat -rn | awk '$1=="default" {print $2}') $(awk '/^nameserver/ {print $2}' /etc/resolv.conf)"
    for sg_k in $sg_keepers; do if in_net "$sg_k" "$sg"; then say "Refusing $sg: covers local/operator/gateway/DNS address $sg_k";return 1;fi;done
    return 0
}
fw_block() { opn_native block "$1"; }
fw_unblock() { opn_native unblock "$1"; }
do_block() {
    need_root
    if [ "$#" -eq 0 ]; then
        [ -s "$VAULT/blocked.txt" ] || { say 'Usage: sh first30-opnsense.sh block IP [IP ...]';return 1; }
        set -- $(blocked_list)
    fi
    say 'Blocks persist in OPNsense and include ROUTED traffic, not only firewall-local traffic. Existing states may still permit traffic; native reload behavior applies. Built-in anti-lockout rules may still permit firewall management access: verify the target path.'
    bb_bad=0
    for bb in "$@"; do
        bb=$(opn_native canonical "$bb") || { bb_bad=1;continue; }
        safety_guard "$bb" || { bb_bad=1;continue; }
        if fw_block "$bb"; then
            if ! awk -v a="$bb" '$1==a {found=1} END{exit !found}' "$VAULT/blocked.txt" 2>/dev/null; then printf '%s %s %s\n' "$bb" "$(now_utc)" "$HOST" >> "$VAULT/blocked.txt";fi
            chmod 600 "$VAULT/blocked.txt";autonote "blocked $bb in and out, routed traffic included";say "  blocked $bb"
        else say "  block failed: $bb";bb_bad=1;fi
    done
    return "$bb_bad"
}
do_quiet() {
    need_root;: >> "$QUIET_UNDO"
    for qp in $SPAM_PROGS; do
        qf=$(command -v "$qp" 2>/dev/null) || continue;qf=$(realpath "$qf")
        case "$qf" in /usr/bin/wall|/usr/bin/write|/usr/local/bin/wall|/usr/local/bin/write) ;; *) say "Refusing unexpected terminal-writer path: $qf";return 1 ;; esac
        safe_destination "$qf" || return 1
        [ -f "$qf" ] && [ ! -L "$qf" ] || continue
        awk -v f="$qf" '$2==f{seen=1} END{exit !seen}' "$QUIET_UNDO" || printf '%s %s\n' "$(stat -f %Lp "$qf")" "$qf" >> "$QUIET_UNDO"
        chmod 000 "$qf" || return 1
        pkill -KILL -x "$qp" 2>/dev/null || :
        say "  $qp: mode 000 (saved prior mode)"
    done
    for qt in /dev/pts/[0-9]* /dev/ttyv[0-9a-f]*; do
        [ -c "$qt" ] && [ ! -L "$qt" ] || continue
        awk -v f="$qt" '$2==f{seen=1} END{exit !seen}' "$QUIET_UNDO" || printf '%s %s\n' "$(stat -f %Lp "$qt")" "$qt" >> "$QUIET_UNDO"
        chmod 600 "$qt"
    done
    chmod 600 "$QUIET_UNDO";autonote 'quiet: wall/write disabled and current terminals 600'
    say 'New terminals and reboot can reset device permissions. Root can still write directly to terminals. undo-quiet restores saved modes.'
}
restore_modes() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    while read -r qm qf; do
        safe_destination "$qf" || { say "Refusing linked/unsafe undo path: $qf";return 1; }
        case "$qm" in ''|*[!0-7]*) say 'Invalid saved mode; stopped.';return 1 ;; esac
        case "$qf" in /usr/bin/wall|/usr/bin/write|/usr/local/bin/wall|/usr/local/bin/write|/dev/pts/[0-9]*|/dev/ttyv[0-9a-f]*|/root|/root/.ssh|/root/.ssh/authorized_keys|/home/*/.ssh|/home/*/.ssh/authorized_keys) ;; *) say "Refusing unexpected saved path: $qf";return 1 ;; esac
        [ ! -L "$qf" ] || { say "Refusing linked path: $qf";return 1; }
        [ ! -e "$qf" ] || chmod "$qm" "$qf" || return 1
    done < "$1"
}
do_undo_quiet() { need_root; if restore_modes "$QUIET_UNDO"; then rm -f "$QUIET_UNDO";autonote 'undo-quiet restored saved modes';else say 'No usable quiet undo record; review it before proceeding.';return 1;fi; }
reload_sshd() {
    sb=$(find_sshd);sc=$(find_cfg)
    "$sb" -t -f "$sc" || return 1
    sp=$(cat /var/run/sshd.pid 2>/dev/null)
    case "$sp" in ''|*[!0-9]*) say 'No verified SSH master PID; use the native GUI/console restart.';return 1 ;; esac
    [ "$sp" -gt 1 ] && [ "$(ps -p "$sp" -o comm= | sed 's|.*/||;s/^[[:space:]]*//')" = sshd ] || return 1
    kill -HUP "$sp"
}
do_ssh() {
    need_root
    sb=$(find_sshd);sc=$(find_cfg)
    [ -z "$sc" ] || safe_destination "$sc" || { say "Linked/unsafe SSH config path; review it first.";return 1; }
    [ -n "$sb" ] && [ -n "$sc" ] || { say 'No supported SSH configuration.';return 1; }
    say 'This RUNTIME PermitRootLogin=no change affects root and any other UID-0 aliases.'
    say 'OPNsense regenerates sshd_config; the restriction may be lost after native reconfiguration/reboot.'
    sa=$(awk -F: '$3!=0 && $7 !~ /(nologin|false)$/ && $7!="" {print $1}' /etc/passwd)
    [ -n "$sa" ] || { say 'No non-UID-0 shell account exists. Create and test an alternative in System > Access > Users first.';return 1; }
    say "Non-UID-0 candidates (test shell and su/sudo access, not just account existence): $sa"
    yes_ask 'Have you tested a NEW non-UID-0 SSH login with working privilege elevation, and verified recovery-console access?' || return 0
    yes_ask 'Does the packet permit disabling root/UID-0 SSH? Apply the runtime change?' || return 0
    [ ! -e "$VAULT/ssh_before.conf" ] || { say 'An SSH undo record already exists. Use undo-ssh/review it first.';return 1; }
    cp -p "$sc" "$VAULT/ssh_before.conf" || return 1
    printf '%s\n' "$sc" > "$VAULT/ssh_path.txt"
    tmp="$VAULT/.first30.ssh.$$"
    { say 'PermitRootLogin no';cat "$sc"; } > "$tmp"
    if ! "$sb" -t -f "$tmp"; then rm -f "$VAULT/ssh_before.conf" "$VAULT/ssh_path.txt" "$tmp";say 'Validation failed. Nothing changed.';return 1;fi
    if ! cat "$tmp" > "$sc";then cp -p "$VAULT/ssh_before.conf" "$sc";say "Write failed; restored the saved runtime config. Check console.";return 1;fi
    if ! reload_sshd; then cp -p "$VAULT/ssh_before.conf" "$sc";reload_sshd; say 'Reload failed; attempted runtime rollback. Check console.';return 1;fi
    hash_file "$sc" > "$VAULT/ssh_after.sha256"
    autonote 'restricted UID-0 SSH at runtime; native regeneration may undo it'
    remind 'Verify fresh non-UID-0 management access; recheck runtime SSH policy after native regeneration'
}
do_undo_ssh() {
    need_root
    [ -s "$VAULT/ssh_before.conf" ] && [ -s "$VAULT/ssh_path.txt" ] || { say 'No SSH undo record.';return 1; }
    sc=$(cat "$VAULT/ssh_path.txt")
    case "$sc" in /usr/local/etc/ssh/sshd_config|/usr/local/usr/local/etc/ssh/sshd_config) ;; *) say 'Unexpected SSH path in undo record.';return 1 ;; esac
    [ "$(hash_file "$sc")" = "$(cat "$VAULT/ssh_after.sha256" 2>/dev/null)" ] || { say 'SSH config changed since the kit edited it. Review the backup and current config; refusing to overwrite unrelated changes.';return 1; }
    sb=$(find_sshd); "$sb" -t -f "$VAULT/ssh_before.conf" || return 1
    cp -p "$VAULT/ssh_before.conf" "$sc" && reload_sshd || return 1
    rm -f "$VAULT/ssh_before.conf" "$VAULT/ssh_path.txt" "$VAULT/ssh_after.sha256"
    autonote 'restored prior runtime SSH policy'
}
do_auditd() { need_root;audit_check;say 'No packages, kernel features, audit policies or immutable locks were changed. Configure supported remote syslog through Status/System settings with your lead.'; }
do_harden() {
    need_root
    say '== Harden one step at a time, with undo (OPNsense-specific)'
    chk_plumbing
    say 'Routing, NAT, DNS/DHCP, VPN, PF enablement and automatic updates are not changed.'
    if yes_ask 'Restrict root home and existing private SSH material permissions?'; then
        : >> "$HUNDO"
        for hp in /root /root/.ssh /root/.ssh/authorized_keys; do
            safe_destination "$hp" || { say "Skipping linked/unsafe hardening path: $hp";continue; }
            [ -e "$hp" ] && [ ! -L "$hp" ] || continue
            awk -v f="$hp" '$2==f{found=1}END{exit !found}' "$HUNDO" || printf '%s %s\n' "$(stat -f %Lp "$hp")" "$hp" >> "$HUNDO"
            case "$hp" in */authorized_keys) chmod 600 "$hp" ;; *) chmod 700 "$hp" ;; esac
        done
        chmod 600 "$HUNDO";autonote 'hardened existing root home/SSH permissions'
    fi
    if yes_ask 'Apply terminal spam protection (wall/write and current terminal permissions)?'; then do_quiet;fi
    if yes_ask 'Review and optionally apply runtime UID-0 SSH restriction?'; then do_ssh;fi
    say 'For durable management source restrictions, use Firewall > Rules with console recovery and your actual topology.'
    say 'For HTTPS, DNS rebinding checks, authorized keys, MFA and remote syslog, use native OPNsense settings.'
    say 'No Linux kernel/sysctl, chattr, user namespace or module-locking hardening was applied to the router.'
    remind 'Verify scoring after each hardening step; record native GUI changes separately'
}
do_undo_harden() {
    need_root
    yes_ask 'Restore saved harden permissions? (quiet and SSH have separate undo commands.)' || return 0
    if restore_modes "$HUNDO"; then rm -f "$HUNDO";autonote 'restored harden permission changes';else say 'No usable harden undo record.';return 1;fi
    say 'If selected earlier: sh first30-opnsense.sh undo-quiet ; sh first30-opnsense.sh undo-ssh'
}
do_bugs() { need_root;chk_bugs; }
do_domain() { need_root;chk_domain; }
do_locksvc() {
    need_root
    say "== Service confinement assessment: ${1:-select a service}"
    opn_native services
    say 'Linux systemd sandbox properties (ProtectSystem, NoNewPrivileges, ReadWritePaths) have no direct OPNsense rc.d equivalent.'
    say 'No service account, chroot, jail, Capsicum setting or service configuration was changed.'
    say 'A jail/chroot/privilege-drop policy must match the program and routing dependencies; use a separate practice test and a service-specific plan.'
    return 0
}
do_unlocksvc() { need_root;say 'This port does not install a systemd sandbox, so there is no lock-svc mutation to undo.'; }
kick_show() { say 'Logged in now:';who;say 'Firewall-owned connected TCP sockets:';conns | head -25; }
kick_main() {
    kt=${1:-};kick_show
    [ -n "$kt" ] || { [ -t 0 ] || { say 'Usage: kick IP|ACCOUNT|pts/N|ttyvN';return 1; };ask 'One IP address, account or terminal to remove:';kt=$ANS; }
    [ -n "$kt" ] || return 0
    km_tty=$(tty 2>/dev/null | sed 's|^/dev/||')
    if valid_ip "$kt"; then
        case "$kt" in */*) say 'Kick one host, not a network.';return 1 ;; esac
        safety_guard "$kt" || return 1
        yes_ask "Block $kt in both directions (including routed traffic), then remove only its PF states?" || return 0
        facts_start "kick $kt"
        if ! do_block "$kt"; then fact 'block failed; did not kill PF states';return 1;fi
        case "$kt" in *:*) ka=::/0 ;; *) ka=0.0.0.0/0 ;; esac
        pfctl -k "$kt" && pfctl -k "$ka" -k "$kt" || { fact 'PF state removal failed or was partial';return 1; }
        fact "blocked $kt and removed PF states to/from that host"
        say 'Blocked future traffic and killed target PF states. This does not kill a detached shell or remove persistence.'
    else
        case "$kt" in pts/[0-9]*|ttyv[0-9a-f]*|ttyu[0-9]*)
            case "$kt" in *[!A-Za-z0-9/]*) say 'Invalid terminal';return 1 ;; esac
            [ "$kt" != "$km_tty" ] || { say 'Your current terminal is protected.';return 1; }
            who | awk -v t="$kt" '$2==t {found=1;print} END{exit !found}' || { say 'Terminal is absent from who; review ps before manual action.';return 1; }
            ps -t "$kt" -o pid=,user=,command=
            yes_ask "End processes on $kt?" || return 0
            facts_start "kick terminal $kt"
            pkill -KILL -t "$kt" || return 1
            fact "ended terminal $kt" ;;
        *)
            getent passwd "$kt" >/dev/null 2>&1 || { say 'Target is not an IP, terminal or known account.';return 1; }
            ku=$(id -u "$kt");kl=$(logname 2>/dev/null)
            [ "$ku" -ge 1000 ] && [ "$kt" != "$kl" ] && [ "$kt" != "${SUDO_USER:-}" ] || { say 'UID-0, system and current-login accounts are protected. Select a terminal instead.';return 1; }
            ps -U "$kt" -o pid=,command=
            yes_ask "Stop every process owned by $kt? Services using the account will stop too." || return 0
            facts_start "kick account $kt"
            pkill -KILL -U "$ku" || return 1
            fact "stopped processes of $kt"
            if yes_ask 'Also disable this managed account in System > Access > Users?';then opn_native user-action "$kt" disable || return 1;fact "disabled $kt";fi ;;
        esac
    fi
    autonote "kicked target $kt";remind "Incident report for kick $kt on $HOST (facts: $FACTS)"
}
safe_destination() {
    sd=$1
    case "$sd" in /*) ;; *) return 1 ;; esac
    case "$sd" in *'/../'*|*/..|*'/./'*|*[!A-Za-z0-9_./+-]*) return 1 ;; esac
    while [ "$sd" != / ]; do [ ! -L "$sd" ] || return 1;sd=$(dirname "$sd");done
}
do_evidence() {
    need_root; ev=${1:-}
    [ -n "$ev" ] || { say 'Usage: evidence /full/path OR evidence pid:NUMBER';return 1; }
    ep=''
    case "$ev" in pid:*) ep=${ev#pid:} ;; /proc/[0-9]*/exe) ep=${ev#/proc/};ep=${ep%/exe} ;; esac
    if [ -n "$ep" ]; then
        case "$ep" in *[!0-9]*) say 'Invalid PID';return 1 ;; esac
        evr=$(proc_path "$ep")
        ev_kind=process
    else
        case "$ev" in /*) ;; *) say 'Use an absolute evidence path.';return 1 ;; esac
        evr=$(realpath "$ev" 2>/dev/null);ev_kind=file
        [ -n "$evr" ] || { say 'Evidence path is unavailable.';return 1; }
    fi
    qd="$VAULT/quarantine";mkdir -p "$qd";chmod 700 "$qd"
    en=$(basename "${evr:-process_$ep}" | tr -c 'A-Za-z0-9_.-' '_')
    dest="$qd/${TS}_$en.evidence";meta="$dest.txt"
    if [ -n "$evr" ] && [ -f "$evr" ]; then
        es=$(stat -f %z "$evr")
        [ "$es" -le $((MAXMB*1024*1024)) ] || { say 'Evidence file exceeds MAXMB. Copy to approved external evidence storage.';return 1; }
        if ! cat "$evr" > "$dest";then rm -f "$dest";say 'Evidence copy failed.';return 1;fi
        chmod 400 "$dest";eh=$(hash_file "$dest")
    elif [ -n "$evr" ] && [ -d "$evr" ]; then
        case "$evr/" in "$VAULT/"|"$VAULT/"*) say 'Refusing to archive the vault into itself.';return 1 ;; esac
        es=$(du -sk "$evr" | awk '{print $1}')
        [ "$es" -le $((MAXMB*1024)) ] || { say 'Evidence folder exceeds MAXMB.';return 1; }
        dest="$dest.tgz";meta="$dest.txt"
        tar -czf "$dest" --exclude="${VAULT#/}" -C / "${evr#/}" || { say 'Evidence archive failed/changed while reading; inspect it before using.';return 1; }
        chmod 400 "$dest";eh=$(hash_file "$dest")
    elif [ -n "$ep" ]; then
        dest='';eh='unavailable';say 'Executable bytes are unavailable. FreeBSD has no Linux /proc/PID/exe recovery handle here; saving process metadata only.'
    else say 'Not a regular file or directory.';return 1;fi
    {
        say "== Evidence on $HOST at $(now_utc)"
        say "original : ${evr:-unavailable}"
        say "copy     : ${dest:-METADATA ONLY} (data copy; no executable permission)"
        say "sha256   : $eh"
        [ -z "$evr" ] || stat -f 'metadata : %N | uid=%u gid=%g mode=%Lp flags=%Sf size=%z | birth=%B change=%c modify=%m access=%a' "$evr" 2>/dev/null
        if [ -n "$ep" ]; then
            say "process  : $ep"
            ps -p "$ep" -o pid=,ppid=,uid=,tty=,lstart=,command=
            procstat -b "$ep";procstat -f "$ep";procstat -v "$ep"
        fi
        if [ -n "$evr" ];then say "package  : $(pkg_owner "$evr") (blank can mean base-OS or unowned)";fstat "$evr" 2>/dev/null;fi
        say 'The original was not stopped or removed. Copies can still be explicitly run/interpreted by root: do not execute evidence.'
    } 2>&1 | sanitize | tee "$meta" >> "$qd/evidence_log.txt"
    chmod 600 "$meta" "$qd/evidence_log.txt"
    cat "$meta"
    autonote "saved evidence ${evr:-pid:$ep}, sha256 $eh"
}
do_restore() {
    need_root;rp=${1:-}
    [ -n "$rp" ] || { ask 'Absolute file/folder path to restore:';rp=$ANS; }
    rp=${rp%/};safe_destination "$rp" || { say 'Unsafe, linked, or unsupported restore path.';return 1; }
    case "$rp" in ''|/|/etc|/usr|/usr/local|/root|/home|/boot|/bin|/sbin|"$VAULT"|"$VAULT"/*) say 'Choose one specific ordinary file/subfolder, outside the vault.';return 1 ;; esac
    case "$rp" in /conf|/conf/*|/cf/conf/*|/etc/master.passwd|/etc/passwd|/etc/pwd.db|/etc/spwd.db|/etc/group|/etc/ssh/sshd_config|/etc/ssh/sshd_config.d/*|/usr/local/etc/ssh/sshd_config|/usr/local/etc/ssh/sshd_config.d/*|/usr/local/etc/lighttpd_webgui/*|/var/unbound/*|/etc/crontab|/var/etc|/var/etc/*)
        say 'This is OPNsense configuration/account/generated state. Use System > Configuration > Backups or console recovery with the protected config XML; do not overwrite runtime databases independently.';return 1 ;;
    esac
    rb=$(ls -1tr "$VAULT"/backup_"$HOST"_*.tgz 2>/dev/null | head -1)
    recovery_source "$rb" tgz || return 1
    rb=$recovered_source
    [ -n "$rb" ] || { say 'No start-of-game archive.';return 1; }
    rh=$(awk 'NR==1{print $1}' "$rb.sha256" 2>/dev/null)
    [ -n "$rh" ] && [ "$(hash_file "$rb")" = "$rh" ] || { say 'Backup checksum mismatch/missing: stop and verify the archive.';return 1; }
    rr=${rp#/}; rl="$VAULT/.first30.restore_list.$$"
    tar -tzf "$rb" > "$rl" || return 1
    if ! awk -v p="$rr" '$0==p || $0==p"/" || index($0,p"/")==1 {found=1}END{exit !found}' "$rl";then say 'That path is not in the first backup.';return 1;fi
    rt=$(mktemp -d "$VAULT/.restore.XXXXXXXX") || return 1
    chmod 700 "$rt"
    if ! tar -xzf "$rb" -C "$rt" "$rr";then rm -rf "$rt";say 'Could not safely extract the selected path.';return 1;fi
    if [ -n "$(find "$rt" -type l -print | head -1)" ];then say 'Selected backup contains symlinks; review manually rather than following them during restore.';rm -rf "$rt";return 1;fi
    rcfile="$VAULT/.first30.restore_changes.$$";: > "$rcfile"
    find "$rt/$rr" -type f -print | while read -r rf;do
        rd=${rf#"$rt"}
        safe_destination "$rd" || { printf 'UNSAFE %s\n' "$rd";continue; }
        if [ ! -e "$rd" ] || ! cmp -s "$rf" "$rd";then printf 'RESTORE %s\n' "$rd";fi
    done > "$rcfile"
    if grep -q '^UNSAFE ' "$rcfile";then cat "$rcfile";rm -rf "$rt";return 1;fi
    if [ ! -s "$rcfile" ];then say 'Existing files match the backup.';rm -rf "$rt";return 0;fi
    say "== Differences from $rb";head -40 "$rcfile"
    say 'Only changed/missing backup files will be restored. New files are left in place and need separate review.'
    yes_ask 'Preserve the current selected path as evidence, then restore these files?' || { rm -rf "$rt";return 0; }
    if [ -e "$rp" ] && ! ( do_evidence "$rp" );then say 'Evidence copy failed; restore stopped.';rm -rf "$rt";return 1;fi
    rbad=0
    while read -r _ rd;do
        safe_destination "$rd" || { rbad=1;break; }
        mkdir -p "$(dirname "$rd")" && cp -p "$rt$rd" "$rd" || { rbad=1;break; }
        say "  restored $rd"
    done < "$rcfile"
    rm -rf "$rt"
    [ "$rbad" = 0 ] || { say 'Restore stopped partway. Review completed copies and permissions/file flags.';return 1; }
    autonote "restored backup files under $rp from $rb"
    say 'Test the native service configuration and application response before a deliberate service restart.'
}
do_findpass() {
    need_root;read_secret 'Password to find (hidden; only filenames are reported):' || return 1
    [ -n "$SECRET" ] || return 0
    fp="$VAULT/.fp.$$";printf '%s\n' "$SECRET" > "$fp";chmod 600 "$fp";SECRET=''
    say 'Searching config, GUI, script, home and temp paths; vault excluded. Large files and unreadable paths may be skipped.'
    find /conf /etc /root /home /usr/local/etc /usr/local/www /tmp /var/tmp -xdev \
        -path "$VAULT" -prune -o -type f -size -16777216c -exec grep -I -l -F -f "$fp" {} + 2>/dev/null | head -60
    rm -f "$fp";decoy_rearm
    say 'A search may read your bait; decoy timestamps were rearmed. Update dependent services when rotating a shared secret.'
}
do_scrub() {
    need_root
    say 'Change the leaked password first. This only removes matching lines from ordinary history files; auth/filter/audit logs are preserved.'
    yes_ask 'Has the leaked password already been changed?' || return 0
    read_secret 'OLD password to remove from histories (hidden):' || return 1
    [ "${#SECRET}" -ge 4 ] || { SECRET='';say 'At least four characters required.';return 1; }
    sp="$VAULT/.scrub.$$";printf '%s\n' "$SECRET" > "$sp";chmod 600 "$sp";SECRET=''
    for shome in /root $(awk -F: '$6 ~ /^\/home\// {print $6}' /etc/passwd | sort -u);do
        for sf in "$shome"/.history "$shome"/.sh_history "$shome"/.bash_history "$shome"/.zsh_history "$shome"/.mysql_history "$shome"/.psql_history;do
            [ -f "$sf" ] && [ ! -L "$sf" ] || continue
            safe_destination "$sf" || continue
            sn=$(grep -c -F -f "$sp" "$sf" 2>/dev/null)
            [ "${sn:-0}" -gt 0 ] || continue
            st="$VAULT/.first30.scrubbed.$$";grep -v -F -f "$sp" "$sf" > "$st"
            cat "$st" > "$sf" || { rm -f "$sp" "$st";return 1; }
            rm -f "$st";say "  removed $sn matching history lines from $sf"
        done
    done
    rm -f "$sp";autonote 'scrubbed a rotated leaked password from ordinary histories; audit/auth/filter logs preserved'
    say 'Open shells may rewrite in-memory history. In tcsh, inspect history and clear only the exposed entries; coordinate any broader history reset as an evidence decision.'
}
do_trace() {
    need_root;ti=${1:-};valid_ip "$ti" || { say 'Usage: trace IP';return 1; }
    case "$ti" in */*) say 'Trace one host, not a CIDR.';return 1;; esac
    say "== First and last matching records PER available OPNsense log for $ti"
    tt="$VAULT/.trace.$$";tl_list="$VAULT/.first30.logs.$$";opn_log_files > "$tl_list";seen=0
    while IFS= read -r tl; do
        log_read "$tl" | grep -F -w -e "$ti" > "$tt"
        [ -s "$tt" ] || continue;seen=1
        say "  $tl: $(wc -l < "$tt") matches"
        say "    first: $(head -1 "$tt" | cut -c1-220)"
        say "    last:  $(tail -1 "$tt" | cut -c1-220)"
    done < "$tl_list"
    [ "$seen" = 1 ] || say '  No matches in available selected logs; absence is not proof of no activity.'
    say '== Live firewall-owned sockets';sockstat -46 -c | grep -F -w -e "$ti"
    say '== Live routed/local PF states';pfctl -ss | grep -F -w -e "$ti"
    rm -f "$tt" "$tl_list"
}
new_decoy_guard() {
    nd=$1
    safe_destination "$nd" || { say 'Bait needs a simple absolute path without symlinked parents.';return 1; }
    case "$nd" in /root/*|/home/*|/var/backups/*|/opt/*|/srv/*) ;; *) say 'Choose a dedicated existing home/backup/app folder.';return 1 ;; esac
    case "$nd" in "$VAULT"/*|*/.ssh/*|*/.history|*/.profile|*/.cshrc|*/.tcshrc) say 'Not a vault, SSH or shell startup path.';return 1 ;; esac
    [ ! -e "$nd" ] && [ ! -L "$nd" ] || { say 'That path already exists.';return 1; }
    ndp=$(dirname "$nd")
    [ -d "$ndp" ] && [ "$(stat -f %u "$ndp")" = 0 ] || { say 'Bait parent must be an existing root-owned directory.';return 1; }
    ndm=$(stat -f %Lp "$ndp");ndo=${ndm#${ndm%??}}
    case "$ndo" in *[2367]*) say 'Bait parent must not allow group/other writes.';return 1 ;; esac
}
do_decoy() {
    if [ -n "${1:-}" ];then need_root;new_decoy_guard "$1" || return 1;fi
    ( set -C;do_decoy_body "$@" )
}
do_bait() {
    need_root;bp=${1:-}
    [ -n "$bp" ] || { say "Bait: ${BAIT:-not planted}";return 0; }
    [ -z "$BAIT" ] || { say "Bait already exists: $BAIT";return 1; }
    new_decoy_guard "$bp" || return 1
    do_decoy "$bp" login || return 1
    bu=$(tail -1 "$DECOYS" | awk '{print $2}')
    printf '%s %s %s\n' "$bp" "$bu" "$(now_utc)" > "$VAULT/bait.txt";chmod 600 "$VAULT/bait.txt"
    BAIT=$bp;BAITUSER=$bu
    say 'Bait is also tracked as a decoy. No real login account was created. Atime is a hint, not a reliable read audit.'
}
trip_hits() {
    [ -s "$VAULT/trip-trackers.txt" ] || { say 'No recorded OPNsense tripwire labels.';return 0; }
    filter_log | grep -F -f "$VAULT/trip-trackers.txt" | tail -25
    say 'These are PF log hits selected by native OPNsense rule hashes, not proof of hostile intent.'
}
do_trip() {
    need_root
    case "${1:-}" in
    on)
        ports='';lp=" $(sockstat -46 -l 2>/dev/null | awk 'NR>1{n=split($6,a,":");print a[n]}' | sort -u | tr '\n' ' ') "
        for tp in 46291 46292 46293;do case "$lp" in *" $tp "*) say "Skipping occupied port $tp" ;; *) ports="$ports $tp" ;; esac;done
        [ -n "$ports" ] || { say 'No free tripwire ports.';return 1; }
        say "Tripwire will LOG AND BLOCK inbound TCP to firewall-local ports:$ports. It does not expose a listener."
        yes_ask 'Are these unused/unscored ports in the packet, and may these log rules be added?' || return 0
        opn_native trip-on $ports || return 1
        opn_native trip-trackers > "$VAULT/trip-trackers.txt";chmod 600 "$VAULT/trip-trackers.txt"
        autonote "enabled logged-block tripwire on$ports" ;;
    off)
        opn_native trip-off || return 1
        rm -f "$VAULT/trip-trackers.txt";autonote 'removed only first30 tripwire rules' ;;
    '') trip_hits ;;
    *) say 'Usage: trip on|off (no argument lists hits)';return 1 ;;
    esac
}
do_facts() {
    need_root;fx=${1:-}
    facts_start "${fx:-current firewall incident}"
    {
        say "===== Facts collection $(now_utc) =====";os_name;ip_all
        if valid_ip "$fx";then (do_trace "$fx")
        elif [ -n "$fx" ] && [ -e "$fx" ];then stat -f '%N uid=%u gid=%g mode=%Lp size=%z ctime=%c mtime=%m' "$fx";[ ! -f "$fx" ] || hash_file "$fx"
        elif [ -n "$fx" ];then id "$fx" 2>/dev/null;last -n 5 "$fx" 2>/dev/null
        else who;opn_native services;fi
        say '--- Recent team notes ---';tail -20 "$NOTES" 2>/dev/null
    } 2>&1 | sanitize >> "$FACTS"
    say "Facts saved: $FACTS. Your team supplies the event-specific interpretation and report."
}
do_access_menu() {
    need_root
    [ -t 0 ] || { say 'Use an interactive terminal for row selection.'; return 1; }
    case "$1" in
        users) ac_kind=users; ac_title='Local users' ;;
        keys) ac_kind=keys; ac_title='SSH authorized keys' ;;
        *) return 1 ;;
    esac
    while :; do
        say ""
        say "== $ac_title"
        say '  1  Select entries to disable'
        say '  2  Select entries to re-enable'
        say '  3  List configured entries'
        say '  0  Back'
        ask 'Choose a number:'
        case "$ANS" in
            0|'') return 0 ;;
            1) ac_op=disable ;;
            2) ac_op=enable ;;
            3) opn_native "$ac_kind" --menu; continue ;;
            *) say 'Choose 1, 2, 3 or 0.'; continue ;;
        esac
        # Only the saved configuration determines row order. Bind the list, preview
        # and apply to it. The native lock is released before every prompt.
        ac_hash=$(hash_file /conf/config.xml) || { say 'Cannot read configuration.'; return 1; }
        opn_native "$ac_kind" --menu --expect-config "$ac_hash" || continue
        ask 'Enter row numbers separated by spaces or commas (0 or Enter cancels):'
        ac_rows=$ANS
        case "$ac_rows" in 0|'') say 'No change applied.'; continue ;; esac
        if [ "${#ac_rows}" -gt 4096 ]; then say "Selection too long."; continue; fi
        set -- "$ac_kind-$ac_op" --expect-config "$ac_hash" --rows "$ac_rows"
        opn_native "$@" || { say 'Selection refused. Check the message above and refresh the list.'; continue; }
        if [ "$ac_op" = disable ]; then
            yes_ask 'Recovery console and alternate access tested. Apply this preview?' || { say 'No change applied.'; continue; }
            set -- "$@" --console-ready
        else
            yes_ask 'Apply this preview?' || { say 'No change applied.'; continue; }
        fi
        if opn_native "$@" --apply; then
            autonote "Verified $ac_kind-$ac_op. See the private access log in the vault."
        else
            say 'Change refused or incomplete. Check the recovery copy and access log if created.'
        fi
    done
}

do_user() {
    need_root;un=${1:-}
    if [ -z "$un" ];then chk_accounts;say 'Inspect a managed account: user NAME';return 0;fi
    case "$un" in ''|*[!A-Za-z0-9_.-]*|-*) say 'Unsupported account name.';return 1;; esac
    umeta=$(opn_native user-meta "$un") || return 1
    uid=$(printf '%s\n' "$umeta" | cut -f1);f30_user_home=$(printf '%s\n' "$umeta" | cut -f2)
    getent passwd "$un" 2>/dev/null || say 'Managed GUI-only account (no OS account).'
    last -n 4 "$un" 2>/dev/null
    opn_native accounts
    [ -t 0 ] || return 0
    if [ "$uid" = 0 ] || [ "$un" = "$(logname 2>/dev/null)" ] || [ "$un" = "${SUDO_USER:-}" ];then say 'UID-0/current login is protected.';return 0;fi
    say 'Use 30 for account policy only or 31 for individual SSH keys. Choices below can also affect processes or cron.'
    say '  1  Disable this managed account and stop its matching OS processes'
    say '  2  Remove direct/delegated local privileges'
    say '  3  Preserve/remove configured and live SSH keys plus per-user cron'
    say '  4  Remove this managed account; preserve home evidence first'
    say '  5  Enable this managed account; expiry/keys/MFA still need review'
    ask 'Choice (Enter leaves it unchanged):';uc=$ANS
    case "$uc" in 1|2|3|4|5) ;; *) return 0;; esac
    yes_ask "Has the team approved modifying $un after checking service/scoring dependencies?" || return 0
    opn_native user-check "$un" || return 1
    if [ "$uc" = 4 ] && [ -n "$f30_user_home" ];then
        case "$f30_user_home" in /home/*) [ ! -d "$f30_user_home" ] || (do_evidence "$f30_user_home") || return 1;; *) say 'Unexpected home path; use manual review.';return 1;; esac
    fi
    if [ "$uc" = 4 ] && [ -f "/var/cron/tabs/$un" ];then say 'Preserve/remove this per-user cron with option 3 before deleting the account.';return 1;fi
    case "$uc" in
     1) opn_native user-action "$un" disable || return 1;user_stop_processes "$un" "$uid" || return 1;;
     2) opn_native user-action "$un" deadmin || return 1;;
     3)
        [ -z "$f30_user_home" ] || for uk in "$f30_user_home"/.ssh/authorized_keys*;do [ ! -f "$uk" ] || (do_evidence "$uk") || return 1;done
        opn_native user-action "$un" keys || return 1
        [ -z "$f30_user_home" ] || for uk in "$f30_user_home"/.ssh/authorized_keys*;do [ ! -f "$uk" ] || { safe_destination "$uk" && rm -f "$uk"; } || return 1;done
        if [ -f "/var/cron/tabs/$un" ];then (do_evidence "/var/cron/tabs/$un") || return 1;crontab -r -u "$un" || return 1;fi;;
     4) user_stop_processes "$un" "$uid" || return 1;opn_native user-action "$un" delete || return 1;;
     5) opn_native user-action "$un" enable || return 1;;
    esac
    autonote "OPNsense user $un action $uc; verify fresh authentication";remind "Report account action $uc for $un; OS home evidence retained as applicable."
}
do_scout() { say '== OPNsense scout';os_name;uname -a;ifconfig -a 2>/dev/null;netstat -rn 2>/dev/null;say 'Map WAN/LAN/OPT, VLANs, VIPs/CARP, gateways, NAT, VPN, DHCP/DNS and management sources before changing the router.'; }
do_sos() {
    need_root;say '== Something is wrong right now';date -u;df -h;sockstat -46 -l | head -25
    say '  1  One service is down';say '  2  Management/login problem';say '  3  Routing, NAT or DNS problem';say '  4  Suspicious session/process';say '  Enter  read-only overview and return'
    ask 'What is wrong?'
    case "$ANS" in
    1) opn_native services;ask 'Service name/key to inspect (Enter leaves it alone):';sv=$ANS
       [ -n "$sv" ] || return 0
       say 'Review native logs and configuration first; a restart briefly affects clients.'
       if yes_ask "Restart exactly service $sv?";then opn_native service-restart "$sv" || return 1;autonote "SOS restarted service $sv";fi ;;
    2) who;chk_accounts;chk_sshd;say 'Use the recovery console and System > Access > Tester and System > Access > Users. If first30 changed SSH, inspect undo-ssh. Avoid changing multiple credentials at once.' ;;
    3) ifconfig -a;netstat -rn;cat /etc/resolv.conf;pfctl -si;pfctl -sn
       say 'Inspect Firewall > Diagnostics > States and Interfaces > Diagnostics > Packet Capture on the expected ingress/egress. Compare saved filter/NAT/aliases. Never use pfctl -d or a global state/rule flush as a shortcut.' ;;
    4) kick_show;ask 'One PID to inspect (no kill is automatic):';sv=$ANS
       case "$sv" in ''|*[!0-9]*) ;; *) ps -p "$sv" -o pid=,ppid=,uid=,tty=,command=;procstat -b "$sv";procstat -f "$sv" ;; esac ;;
    *) opn_native services;pfctl -si ;;
    esac
    remind 'After SOS: verify scored application response, fresh management access and team notes'
}

do_unblock() {
    need_root
    [ "$#" -gt 0 ] || { say 'Usage: unblock IP [IP ...]';return 1; }
    ub_bad=0
    for ub in "$@";do
        ub=$(opn_native canonical "$ub") || { ub_bad=1;continue; }
        if fw_unblock "$ub";then
            if [ -f "$VAULT/blocked.txt" ];then awk -v a="$ub" '$1!=a' "$VAULT/blocked.txt" > "$VAULT/.first30.unblock.$$" && mv "$VAULT/.first30.unblock.$$" "$VAULT/blocked.txt" || return 1;fi
            autonote "unblocked $ub";say "  unblocked $ub"
        else say "  unblock failed: $ub; saved entry retained";ub_bad=1;fi
    done
    return "$ub_bad"
}
do_unprotect() {
    need_root
    for up in "$@";do
        [ -f "$PROTECT" ] || break
        awk -v a="$up" '$1!=a' "$PROTECT" > "$VAULT/.first30.unprotect.$$" && mv "$VAULT/.first30.unprotect.$$" "$PROTECT" || return 1
        say "No longer protected: $up"
    done
}

# --- Reporting and dispatch. Preserve the command/menu vocabulary of first30.
reminders_count() { if [ -s "$REMIND" ];then awk 'NF{n++}END{print n+0}' "$REMIND";else say 0;fi; }
report_capture() {
    cap_path=$1;shift
    cap_fifo="$VAULT/.first30.report.$$"
    rm -f "$cap_fifo";mkfifo -m 600 "$cap_fifo" || return 1
    sanitize < "$cap_fifo" | tee "$cap_path" & cap_pid=$!
    ( "$@" ) > "$cap_fifo" 2>&1;cap_rc=$?
    wait "$cap_pid";cap_filter_rc=$?
    rm -f "$cap_fifo";chmod 600 "$cap_path"
    [ "$cap_filter_rc" = 0 ] || return "$cap_filter_rc"
    return "$cap_rc"
}
do_recon() { need_root;rep="$VAULT/recon_${HOST}_$TS.txt";report_capture "$rep" recon_body; }
do_hunt() {
    need_root
    [ -f "$BASE" ] || { say 'No baseline. Run recon (menu 1) first.';return 1; }
    report="$VAULT/hunt_${HOST}_$TS.txt";DETAILS="$VAULT/hunt_${HOST}_${TS}_details.txt"
    PREV_SNAP=$(ls -1t "$VAULT"/snapshot_"$HOST"_*.txt 2>/dev/null | head -1)
    [ -n "$PREV_SNAP" ] || PREV_SNAP=$BASE
    report_capture "$report" hunt_body
}
decode_error() {
    F30_ERR=$1 awk -F'@@' 'BEGIN{t=tolower(ENVIRON["F30_ERR"])} /^#/||NF<3{next} t~$1{n++;printf "  %d. %s\n     Next: %s\n",n,$2,$3} END{if(!n)print "  No specific match. Keep the complete error and service log; ask your lead before changing unrelated settings."}' <<'F30ERRORS'
timed out|timeout@@No response: route, filtering, target availability, or a slow service.@@Check netstat -rn, PF rules/states and packet capture at each interface; timeout alone does not prove a firewall problem.
connection refused|econnrefused@@The target rejected the connection or no service listens there.@@Check sockstat -46 -l, the service log, and any reject/block rule.
no route|network is unreachable@@A route, interface, gateway or rejecting device prevented delivery.@@Compare ifconfig -a and netstat -rn with the baseline; inspect System > Gateways > Status.
could not resolve|nxdomain|unknown host|name or service not known@@Name resolution failed.@@Check /etc/resolv.conf and native DNS Resolver/Forwarder settings; test the actual DNS server.
address already in use|bind.*failed|eaddrinuse@@Another socket may hold the service port.@@Use sockstat -46 -l to identify PID/program before restarting anything.
certificate|x509|tls.*verify@@A trust, name, expiry or protocol mismatch affected TLS.@@Check time, hostname and Certificate Manager trust; keep certificate verification enabled for real authentication.
permission denied.*publickey@@SSH key selection, authorization or permissions failed.@@Check effective sshd settings, System > Access > Users keys and authorized_keys; password rotation does not revoke keys.
permission denied|authentication failure|incorrect password@@A password, privilege, expiry, key, PAM or source restriction rejected access.@@Use System > Access > Users and System > Access > Tester, plus /var/log/auth.log. Stop after two failed guesses.
operation not permitted|read-only file system@@File flags, securelevel, access policy or a read-only filesystem blocked the action.@@Inspect ls -lo, mount, df -h and kern.securelevel. Do not lock or directly replace generated OPNsense settings.
no space left@@Disk space or inodes are exhausted; logs and services can fail.@@Check df -h and df -i; preserve evidence before removing selected temporary/old files.
segmentation fault|signal 11@@The process crashed; binary, library, memory or configuration issues are possible.@@Inspect native logs, pkg check -s -a and saved critical-file hashes. A crash alone is not evidence of an implant.
command not found|not found@@A tool/path is missing, or a Linux-only command was used on FreeBSD.@@Use procstat, sockstat, pkg and native OPNsense GUI/console tools; do not add a FreeBSD package repository blindly.
data 52e|invalid credentials@@LDAP rejected credentials; 52e specifically means AD authentication failed.@@Check the account and dependent bind secrets with the directory owner; avoid repeated attempts.
data 525@@AD user is missing or renamed.@@Check the DC/user inventory and an approved AD rescue host.
data 530|data 531@@AD logon hours or workstation restrictions denied the login.@@Review the account restrictions on the DC.
data 532|password has expired@@The directory password expired.@@Coordinate a reset and dependent app/scorer credentials.
data 533|account is disabled@@The directory account is disabled.@@Confirm the account should be active, then enable it through approved AD administration.
data 701|account has expired@@The directory account expired.@@Review its expiry on the DC; local OPNsense changes do not fix a remote identity.
data 773|must change password@@AD requires a password reset before ordinary authentication.@@Coordinate a reset and update dependent binds/services.
data 775|locked out@@The AD account is locked.@@Unlock through approved AD tools and find the source of failed attempts.
strong.*authentication required|confidentiality required@@LDAP requires a protected authentication channel.@@Use trusted LDAPS or mandatory StartTLS; do not send an admin bind over cleartext.
clock skew|kerberos@@Time, DNS or domain-controller connectivity may prevent domain authentication.@@Check UTC/NTP and DC records. OPNsense does not normally have an sssd/realm machine join.
(^| )401( |$)|unauthorized@@The application rejected authentication.@@Check the actual application's auth log and dependencies, not only the network port.
(^| )403( |$)|forbidden@@The application denied access.@@Check permissions, authentication policy and any proxy/GUI access restriction.
(^| )404( |$)|not found@@A requested resource or route is absent.@@Check the native web/application config and compare with the backup.
(^| )50[234]( |$)|bad gateway|service unavailable@@A proxy/backend is unavailable or overloaded.@@Inspect lighttpd/PHP-FPM/package service status and logs; restart one selected service only after diagnosis.
F30ERRORS
}

opn_log_files() {
    # OPNsense usually uses component directories and a latest.log symlink.
    # Resolve/deduplicate only files whose final path remains below /var/log.
    for ol_f in /var/log/auth.log* /var/log/system.log* /var/log/filter.log* /var/log/lighttpd.log* /var/log/resolver.log* /var/log/openvpn.log* /var/log/ipsec.log* \
        /var/log/audit/* /var/log/system/* /var/log/filter/* /var/log/lighttpd/* /var/log/resolver/* /var/log/unbound/* /var/log/openvpn/* /var/log/ipsec/* /var/log/backend/* /var/log/configd/*; do
        [ -f "$ol_f" ] || continue
        ol_r=$(realpath "$ol_f" 2>/dev/null) || continue
        case "$ol_r" in /var/log/*) printf '%s\n' "$ol_r" ;; esac
    done | sort -u
}

filter_log() {
    opn_log_files | while IFS= read -r fl; do case "$fl" in /var/log/filter/*|/var/log/filter.log*) log_read "$fl" ;; esac; done
}

user_stop_processes() {
    usp_name=$1;usp_uid=$2
    case "$usp_uid" in ''|*[!0-9]*) say 'Invalid selected UID.';return 1;; esac
    [ "$usp_uid" -ge 1000 ] || { say 'UID-0/system processes are protected.';return 1; }
    usp_now=$(getent passwd "$usp_name" 2>/dev/null | cut -d: -f3)
    [ -n "$usp_now" ] || { say 'GUI-only account: no OS processes to terminate.';return 0; }
    [ "$usp_now" = "$usp_uid" ] || { say 'OS identity changed; no processes were stopped.';return 1; }
    pkill -KILL -U "$usp_uid" 2>/dev/null || :
}

do_preflight() { need_root;opn_native health; }

main() {
    cmd=${1:-};[ "$#" -eq 0 ] || shift
    case "$cmd" in
        help|-h|--help) usage;return 0 ;;
        learn) LEARN=1;main "$@";return $? ;;
        why) do_why "$*";return $? ;;
        scout) do_scout;return $? ;;
    esac
    # Never execute Linux fallbacks or mutate a non-OPNsense machine.
    [ "$(uname -s)" = FreeBSD ] && [ -f /usr/local/etc/inc/config.inc ] && [ -f /usr/local/opnsense/version/core ] || { say 'Requires OPNsense/FreeBSD. For the command list: sh first30-opnsense.sh help';return 1; }
    case "$cmd" in
        preflight) do_preflight ;;
        recon) do_recon ;;
        backup) do_backup ;;
        all) do_recon && do_backup ;;
        hunt) do_hunt ;;
        auditd) do_auditd ;;
        c2) do_c2 ;;
        block) do_block "$@" ;;
        unblock) do_unblock "$@" ;;
        ssh) do_ssh ;;
        undo-ssh) do_undo_ssh ;;
        quiet) do_quiet ;;
        undo-quiet) do_undo_quiet ;;
        note) do_note "$*" ;;
        notes) do_notes ;;
        nets) do_nets "$@" ;;
        evidence) do_evidence "${1:-}" ;;
        trace) do_trace "${1:-}" ;;
        bait) do_bait "${1:-}" ;;
        sos) do_sos ;;
        harden) do_harden ;;
        undo-harden) do_undo_harden ;;
        bugs) do_bugs ;;
        domain) do_domain ;;
        ad) do_ad ;;
        kick) do_kick "${1:-}" ;;
        restore) do_restore "${1:-}" ;;
        findpass) do_findpass ;;
        facts) do_facts "${1:-}" ;;
        trip) do_trip "${1:-}" ;;
        protect) do_protect "$@" ;;
        unprotect) do_unprotect "$@" ;;
        reminders) do_reminders ;;
        plumbing) do_plumbing ;;
        decoy) do_decoy "${1:-}" "${2:-login}" ;;
        lock-svc) do_locksvc "${1:-}" "${2:-}" ;;
        undo-lock-svc) do_unlocksvc "${1:-}" ;;
        scrub) do_scrub ;;
        fw-restore) do_fwrestore ;;
        report) do_report ;;
        users|keys|users-disable|users-enable|keys-disable|keys-enable) need_root; opn_native "$cmd" "$@" ;;
        user) do_user "${1:-}" ;;
        kit) do_kit "${1:-}" ;;
        menu|'') if [ -t 0 ];then do_menu;else usage;return 1;fi ;;
        *) usage;return 1 ;;
    esac
}

# Stream through the source's terminal-control sanitizer, preserving exit status.
# A FIFO leaves stdin attached to the operator's terminal for menu/password reads.
output_dir=$(mktemp -d /tmp/first30-output.XXXXXXXX) || exit 1
chmod 700 "$output_dir"
output_fifo="$output_dir/output"
mkfifo -m 600 "$output_fifo" || { rmdir "$output_dir";exit 1; }
sanitize < "$output_fifo" & output_filter=$!
( main "$@" ) > "$output_fifo" 2>&1
output_status=$?
wait "$output_filter";output_filter_status=$?
rm -f "$output_fifo";rmdir "$output_dir"
[ "$output_filter_status" = 0 ] || exit "$output_filter_status"
exit "$output_status"

