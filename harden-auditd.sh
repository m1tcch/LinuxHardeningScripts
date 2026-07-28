#!/usr/bin/env bash
#
# harden-auditd.sh — install and load a baseline auditd ruleset, standalone.
#
# Split out of harden-server.sh so you can fix auditd on a host you do NOT want
# to run the full hardening script against (an existing production box, a
# Docker/reverse-proxy host, a Proxmox node). It touches auditd and nothing else.
#
# What it does:
#   1. verifies auditd is installed and the host is not a container
#   2. writes /etc/audit/rules.d/hardening.rules (backing up any previous copy)
#   3. optionally tunes log rotation in /etc/audit/auditd.conf
#   4. loads the rules and VERIFIES they are actually in the kernel
#
# The "augenrules: No change" trap:
#   augenrules only reloads when the ruleset it generates differs from
#   /etc/audit/audit.rules. On a stock Debian box rules.d/audit.rules contains
#   only -D/-b/-f, so 'augenrules --load' reports "No change", exits 0, and
#   leaves you with zero rules. This script always verifies with 'auditctl -l'
#   afterwards and falls back to 'auditctl -R' if the load was a no-op.
#
# Usage (as root):
#   ./harden-auditd.sh [--quiet-rules] [--immutable] [--no-conf] [--dry-run]
#
# Options:
#   --quiet-rules   omit the two high-volume rules (execve privilege escalation
#                   and user file deletions). Use on container/CI hosts where
#                   they generate gigabytes per day.
#   --immutable     append '-e 2' — rules cannot be changed until reboot. Best
#                   practice for a stable host; do NOT use while still tuning.
#   --no-conf       do not touch /etc/audit/auditd.conf (rules only)
#   --dry-run       show what would change and exit without writing anything
#   --revert        remove the rules file this script installed and reload
#
# Safe to re-run. Exit code 0 = rules verified loaded, 1 = something is wrong.
# Transcript appended to /var/log/harden-auditd.log.

set -euo pipefail

RULES_FILE=/etc/audit/rules.d/hardening.rules
AUDITD_CONF=/etc/audit/auditd.conf
LOG_FILE=/var/log/harden-auditd.log
QUIET_RULES=0
IMMUTABLE=0
TUNE_CONF=1
DRY_RUN=0
REVERT=0

log()  { echo "[$(date '+%F %T')] $*"; }
die()  { echo "ERROR: $*" >&2; exit 1; }
STEP=0
section() { STEP=$((STEP + 1)); echo ""; log "===== [$STEP] $* ====="; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --quiet-rules) QUIET_RULES=1; shift ;;
        --immutable)   IMMUTABLE=1; shift ;;
        --no-conf)     TUNE_CONF=0; shift ;;
        --dry-run)     DRY_RUN=1; shift ;;
        --revert)      REVERT=1; shift ;;
        -h|--help)     sed -n '2,36p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)             die "unknown argument: $1 (see --help)" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "must run as root (sudo)"

if (( ! DRY_RUN )); then
    touch "$LOG_FILE" && chmod 600 "$LOG_FILE"
    exec > >(tee -a "$LOG_FILE") 2>&1
fi

echo "=============================================================="
log "auditd hardening — $(hostname)"
(( DRY_RUN )) && log "DRY RUN — nothing will be written"
echo "=============================================================="

# ----------------------------------------------------------- preconditions ---
section "Checking preconditions"

if systemd-detect-virt --container --quiet 2>/dev/null; then
    die "this is a container — the kernel audit subsystem is not namespaced.
       Rules loaded here apply to the whole host (or are refused outright).
       Run this on the hypervisor/host instead."
fi

command -v auditctl >/dev/null \
    || die "auditd is not installed. Installing it is deliberately out of scope
       for this script; run:  apt-get install -y auditd audispd-plugins"
log "auditd binaries present: $(auditctl -v 2>/dev/null || echo 'version unknown')"

# enabled=2 is immutable mode: the kernel refuses rule changes until reboot.
AUDIT_ENABLED=$(auditctl -s 2>/dev/null | awk '/^enabled/{print $2; exit}')
if [[ "$AUDIT_ENABLED" == "2" ]]; then
    log "WARNING: audit is in immutable mode (enabled=2)."
    log "         The new rules will be staged on disk but CANNOT load until reboot."
fi

CURRENT_RULES=$(auditctl -l 2>/dev/null | grep -cve '^No rules' || true)
log "rules currently loaded in the kernel: ${CURRENT_RULES:-0}"

# ----------------------------------------------------------------- revert ----
if (( REVERT )); then
    section "Reverting"
    if [[ -f "$RULES_FILE" ]]; then
        (( DRY_RUN )) && { log "would remove $RULES_FILE and reload"; exit 0; }
        rm -f "$RULES_FILE"
        augenrules --load >/dev/null 2>&1 || true
        log "removed $RULES_FILE and reloaded — rules now: $(auditctl -l 2>/dev/null | grep -cve '^No rules' || echo 0)"
        log "note: rules already in the kernel persist until reboot or 'auditctl -D'"
    else
        log "$RULES_FILE does not exist — nothing to revert"
    fi
    exit 0
fi

# ------------------------------------------------------------- write rules ---
section "Writing $RULES_FILE"

# Built in a temp file first so a failed write never leaves a half-ruleset that
# augenrules would refuse to compile.
TMP_RULES=$(mktemp)
trap 'rm -f "$TMP_RULES"' EXIT

# Emit one watch rule in the modern syntax. auditd 3.1+ warns "Old style watch
# rules are slower" for every -w line, because -w is rewritten internally into
# this form anyway; emitting it directly is faster to evaluate and silences the
# warning. Directories use -F dir= (recursive), files use -F path=.
#
# Paths that do not exist are skipped rather than emitted: the kernel rejects a
# rule for a missing path, and one rejection makes auditctl -R abort the rest of
# the file. That keeps the ruleset portable across hosts without ufw/fail2ban.
SKIPPED_PATHS=()
add_watch() {  # add_watch <path> <perm> <key>
    if [[ -d "$1" ]]; then
        printf -- '-a always,exit -F dir=%s -F perm=%s -F key=%s\n' "$1" "$2" "$3"
    elif [[ -e "$1" ]]; then
        printf -- '-a always,exit -F path=%s -F perm=%s -F key=%s\n' "$1" "$2" "$3"
    else
        printf -- '# skipped, not present on this host: %s (%s)\n' "$1" "$3"
        SKIPPED_PATHS+=("$1")
    fi
}

{
cat <<'EOF'
## Baseline audit rules — harden-auditd.sh
## Managed file: re-running the script overwrites it. Put local additions in
## another file under /etc/audit/rules.d/ (they are concatenated in name order).

# Start from a clean slate, give the kernel a large buffer, and only log a
# failure to send events (-f 1 = printk; -f 2 would panic the kernel).
-D
-b 8192
-f 1

# Identity and privilege files
EOF
add_watch /etc/passwd   wa identity
add_watch /etc/shadow   wa identity
add_watch /etc/group    wa identity
add_watch /etc/gshadow  wa identity
add_watch /etc/sudoers  wa sudoers
add_watch /etc/sudoers.d wa sudoers

echo ""
echo "# SSH and PAM configuration"
add_watch /etc/ssh/sshd_config    wa sshd
add_watch /etc/ssh/sshd_config.d  wa sshd
add_watch /etc/pam.d              wa pam

echo ""
echo "# Login records"
add_watch /var/log/faillog  wa logins
add_watch /var/log/lastlog  wa logins

echo ""
echo "# Privileged command execution"
add_watch /usr/bin/sudo  x priv_cmd
add_watch /bin/su        x priv_cmd

echo ""
echo "# Module loading and time changes"
add_watch /sbin/insmod    x modules
add_watch /sbin/rmmod     x modules
add_watch /sbin/modprobe  x modules
echo "-a always,exit -F arch=b64 -S adjtimex,settimeofday -F key=time_change"

echo ""
echo "# Network environment changes"
add_watch /etc/hosts    wa network
add_watch /etc/network  wa network

echo ""
echo "# Firewall and security tooling configuration"
add_watch /etc/ufw       wa firewall
add_watch /etc/fail2ban  wa fail2ban
add_watch /etc/crowdsec  wa crowdsec
add_watch /etc/audit     wa auditconfig
} > "$TMP_RULES"

if (( ${#SKIPPED_PATHS[@]} > 0 )); then
    log "skipped ${#SKIPPED_PATHS[@]} rule(s) for paths not on this host: ${SKIPPED_PATHS[*]}"
fi

if (( QUIET_RULES )); then
    cat >> "$TMP_RULES" <<'EOF'

# High-volume rules omitted (--quiet-rules): privilege_escalation, delete
EOF
    log "omitting high-volume rules (--quiet-rules)"
else
    cat >> "$TMP_RULES" <<'EOF'

# Privilege escalation: any exec where the effective UID becomes root
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -F key=privilege_escalation

# File deletions by real users (auid>=1000 excludes daemons)
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -F key=delete
EOF
    log "including privilege_escalation and delete rules (high volume on busy hosts —"
    log "  re-run with --quiet-rules if /var/log/audit grows too fast)"
fi

if (( IMMUTABLE )); then
    cat >> "$TMP_RULES" <<'EOF'

# Lock the ruleset until the next reboot. Must be the LAST line.
-e 2
EOF
    log "appending '-e 2' — rules become immutable until reboot (--immutable)"
fi

NEW_RULE_COUNT=$(grep -cE '^[[:space:]]*-[wa][[:space:]]' "$TMP_RULES" || true)
log "ruleset contains $NEW_RULE_COUNT watch/syscall rules"

if (( DRY_RUN )); then
    echo ""
    echo "--- would write $RULES_FILE ---"
    cat "$TMP_RULES"
    echo "--- end ---"
    if [[ -f "$RULES_FILE" ]]; then
        echo ""
        echo "--- diff against the existing file ---"
        diff -u "$RULES_FILE" "$TMP_RULES" || true
    fi
    (( TUNE_CONF )) && echo "" && echo "would also set max_log_file=50, num_logs=5, max_log_file_action=ROTATE in $AUDITD_CONF"
    echo ""
    log "DRY RUN complete — nothing written"
    exit 0
fi

if [[ -f "$RULES_FILE" ]] && ! diff -q "$RULES_FILE" "$TMP_RULES" >/dev/null; then
    BACKUP="${RULES_FILE}.bak.$(date +%Y%m%d%H%M%S)"
    cp -a "$RULES_FILE" "$BACKUP"
    log "existing file backed up to $BACKUP"
fi

install -m 640 -o root -g root "$TMP_RULES" "$RULES_FILE"
log "wrote $RULES_FILE ($(stat -c '%a %U:%G' "$RULES_FILE"))"

# ------------------------------------------------------------ auditd.conf ----
if (( TUNE_CONF )) && [[ -f "$AUDITD_CONF" ]]; then
    section "Tuning log rotation in $AUDITD_CONF"
    # Stock Debian keeps 5 x 8MB = 40MB of audit history, which is a few hours
    # on a busy host. 5 x 50MB is a reasonable floor for incident review.
    # Deliberately NOT touched: space_left_action / admin_space_left_action /
    # disk_full_action — setting those to HALT or SUSPEND can take a host down.
    cp -a "$AUDITD_CONF" "${AUDITD_CONF}.bak.$(date +%Y%m%d%H%M%S)"
    set_conf() {  # set_conf <key> <value>
        if grep -qE "^[[:space:]]*$1[[:space:]]*=" "$AUDITD_CONF"; then
            sed -ri "s|^[[:space:]]*$1[[:space:]]*=.*|$1 = $2|" "$AUDITD_CONF"
        else
            printf '%s = %s\n' "$1" "$2" >> "$AUDITD_CONF"
        fi
        log "  $1 = $2"
    }
    set_conf max_log_file 50
    set_conf num_logs 5
    set_conf max_log_file_action ROTATE
    CONF_CHANGED=1
else
    CONF_CHANGED=0
fi

# ------------------------------------------------------------------- load ----
section "Loading rules"

systemctl is-active --quiet auditd || {
    log "auditd is not running — starting it"
    systemctl enable --now auditd
}

# augenrules compiles rules.d/*.rules into /etc/audit/audit.rules and loads it,
# but it silently does nothing when the generated output is unchanged.
# augenrules echoes the full pre-load state (auditctl -l / -s) plus one warning
# per legacy rule, which buries the useful lines. Collapse repeats and drop the
# status dump — the Verifying section below reports the real outcome.
AUGEN_OUT=$(augenrules --load 2>&1 || true)
if [[ -n "$AUGEN_OUT" ]]; then
    printf '%s\n' "$AUGEN_OUT" \
        | grep -vE '^(enabled|failure|pid|rate_limit|backlog|lost|No rules|backlog_wait_time)' \
        | awk '!seen[$0]++ { print }' \
        | sed 's/^/        augenrules: /' \
        | head -8
fi

LOADED=$(auditctl -l 2>/dev/null | grep -cve '^No rules' || true)
if (( LOADED == 0 )) && [[ "$AUDIT_ENABLED" != "2" ]]; then
    log "augenrules loaded nothing — falling back to 'auditctl -R'"
    auditctl -R /etc/audit/audit.rules 2>&1 | tail -5 || true
    LOADED=$(auditctl -l 2>/dev/null | grep -cve '^No rules' || true)
fi

# auditd re-reads auditd.conf on SIGHUP; it refuses a systemctl restart on
# Debian (RefuseManualStop), so signal it directly.
if (( CONF_CHANGED )); then
    if pkill -HUP -x auditd; then
        log "sent SIGHUP to auditd to re-read $AUDITD_CONF"
    else
        log "WARNING: could not signal auditd — run 'service auditd restart' to apply auditd.conf"
    fi
fi

# ----------------------------------------------------------------- verify ----
section "Verifying"

log "rules loaded in the kernel: $LOADED (file defines $NEW_RULE_COUNT)"
auditctl -s 2>/dev/null | awk '/^enabled|^backlog_limit|^failure|^lost/{print "        " $0}'

if (( LOADED == 0 )); then
    if [[ "$AUDIT_ENABLED" == "2" ]]; then
        log "rules are staged but immutable mode blocks loading — REBOOT to apply"
        exit 1
    fi
    die "rules are on disk but none loaded. Check 'augenrules --check',
       'journalctl -u auditd -n 30 --no-pager', and confirm the kernel was not
       booted with audit=0 (grep audit /proc/cmdline)."
fi

if (( LOADED < NEW_RULE_COUNT )); then
    log "NOTE: fewer rules loaded than defined — the kernel drops rules that"
    log "      reference a path or syscall it does not have. Compare:"
    log "      auditctl -l   vs   grep -E '^-[wa]' $RULES_FILE"
fi

echo ""
echo "=============================================================="
log "auditd hardening complete — $LOADED rules active"
echo "=============================================================="
cat <<EOF

Reading what it collects:

  # everything recorded against one key
  sudo ausearch -k identity -i | tail -40
  sudo ausearch -k priv_cmd -i --start today
  sudo ausearch -k sshd -i --start recent

  # summaries
  sudo aureport --summary
  sudo aureport --auth --summary --start this-week
  sudo aureport --file --summary --start today

  # what is loaded right now / disk usage
  sudo auditctl -l
  sudo du -sh /var/log/audit

Keys in this ruleset: identity, sudoers, sshd, pam, logins, priv_cmd, modules,
time_change, network, firewall, fail2ban, auditconfig$( (( QUIET_RULES )) || echo ", privilege_escalation, delete")

If /var/log/audit grows too fast, re-run with --quiet-rules. Once the ruleset
is stable, re-run with --immutable to lock it until reboot.
EOF
