#!/usr/bin/env bash
#
# audit-server.sh — lifecycle security audit for a server hardened with
# harden-server.sh (or a Debian LXC hardened with harden-lxc.sh).
# Safe to run repeatedly (cron-friendly); makes NO changes.
#
# Container-aware: inside an LXC/container it skips subsystems that are managed
# by the host (chrony, swap, auditd, AppArmor, kernel-global sysctls).
# Requires systemd — for Alpine LXCs rely on the harden-lxc.sh summary instead.
#
# Verifies that everything the hardening script configured is still present
# and running: sshd policy, UFW, fail2ban, CrowdSec, unattended-upgrades,
# chrony, swap, AppArmor/SELinux, auditd, sysctl values, sensitive file
# permissions, Docker daemon hardening, pending updates, and (optionally)
# a fresh Lynis scan.
#
# Usage (as root):
#   ./audit-server.sh [--ssh-port 2222] [--user deploy] [--lynis]
#
# Options:
#   --ssh-port <port>   expected SSH port (default 2222)
#   --user <name>       expected admin user (enables AllowUsers / group checks)
#   --lynis             also run a fresh 'lynis audit system --quick'
#
# Output: [PASS]/[WARN]/[FAIL] per check, summary at the end.
# Exit code: 0 = no failures, 1 = one or more FAILs.
# A timestamped transcript is appended to /var/log/server-audit.log.

set -uo pipefail   # deliberately NOT -e: a failing check must not abort the audit

SSH_PORT=2222
ADMIN_USER=""
RUN_LYNIS=0
LOG_FILE="/var/log/server-audit.log"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ssh-port) SSH_PORT="$2"; shift 2 ;;
        --user)     ADMIN_USER="$2"; shift 2 ;;
        --lynis)    RUN_LYNIS=1; shift ;;
        -h|--help)  grep '^#' "$0" | sed 's/^# \{0,1\}//' | head -25; exit 0 ;;
        *)          echo "unknown argument: $1"; exit 2 ;;
    esac
done

[[ $EUID -eq 0 ]] || { echo "ERROR: must run as root (sudo)"; exit 2; }

touch "$LOG_FILE" && chmod 600 "$LOG_FILE"
exec > >(tee -a "$LOG_FILE") 2>&1

PASS=0; WARN=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  [PASS] %s\n' "$*"; }
warn() { WARN=$((WARN+1)); printf '  [WARN] %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '  [FAIL] %s\n' "$*"; }
hdr()  { printf '\n--- %s ---\n' "$*"; }

svc_active() { systemctl is-active --quiet "$1"; }

IS_CONTAINER=0
systemd-detect-virt --container --quiet 2>/dev/null && IS_CONTAINER=1

echo "=============================================================="
echo " Server security audit — $(hostname) — $(date '+%F %T')"
(( IS_CONTAINER )) && echo " (container detected — host-managed subsystems will be skipped)"
echo "=============================================================="

# ------------------------------------------------------------------ SSH ------
hdr "SSH daemon"
if svc_active ssh || svc_active sshd; then
    ok "sshd service is active"
    SSHD_T=$(sshd -T 2>/dev/null)
    get() { echo "$SSHD_T" | awk -v k="$1" '$1==k {sub($1 FS,""); print; exit}'; }

    [[ "$(get port)" == "$SSH_PORT" ]] \
        && ok "SSH port is $SSH_PORT" \
        || bad "SSH port is '$(get port)', expected $SSH_PORT"
    [[ "$(get permitrootlogin)" == "no" ]] \
        && ok "root login disabled" \
        || bad "PermitRootLogin is '$(get permitrootlogin)', expected no"
    [[ "$(get passwordauthentication)" == "no" ]] \
        && ok "password authentication disabled" \
        || bad "PasswordAuthentication is '$(get passwordauthentication)', expected no"
    [[ "$(get pubkeyauthentication)" == "yes" ]] \
        && ok "public-key authentication enabled" \
        || bad "PubkeyAuthentication is '$(get pubkeyauthentication)', expected yes"
    [[ "$(get kbdinteractiveauthentication)" == "no" ]] \
        && ok "keyboard-interactive auth disabled" \
        || warn "KbdInteractiveAuthentication is '$(get kbdinteractiveauthentication)'"
    if [[ -n "$ADMIN_USER" ]]; then
        echo "$SSHD_T" | grep -qiE "^allowusers .*\b$ADMIN_USER\b" \
            && ok "AllowUsers restricted to include $ADMIN_USER" \
            || warn "AllowUsers does not list $ADMIN_USER (or is unset)"
    fi
    ss -tlnp 2>/dev/null | grep -q ":${SSH_PORT} " \
        && ok "sshd is listening on port $SSH_PORT" \
        || bad "nothing listening on port $SSH_PORT"
else
    bad "sshd service is NOT active"
fi

# ------------------------------------------------------------------ admin user
if [[ -n "$ADMIN_USER" ]]; then
    hdr "Admin user: $ADMIN_USER"
    if id "$ADMIN_USER" &>/dev/null; then
        ok "user exists"
        id -nG "$ADMIN_USER" | grep -qw sudo \
            && ok "member of sudo group" \
            || bad "NOT in sudo group"
        AK="$(getent passwd "$ADMIN_USER" | cut -d: -f6)/.ssh/authorized_keys"
        [[ -s "$AK" ]] \
            && ok "authorized_keys present ($(grep -c '^ssh-\|^ecdsa-' "$AK" 2>/dev/null || echo '?') key(s))" \
            || bad "authorized_keys missing or empty at $AK"
    else
        bad "user does not exist"
    fi
    passwd -S root 2>/dev/null | awk '{print $2}' | grep -q '^L' \
        && ok "root account password is locked" \
        || warn "root account password is NOT locked"
fi

# ------------------------------------------------------------------ UFW ------
hdr "Firewall (UFW)"
if command -v ufw >/dev/null; then
    UFW_STATUS=$(ufw status verbose 2>/dev/null)
    echo "$UFW_STATUS" | grep -q "Status: active" \
        && ok "UFW is active" \
        || bad "UFW is NOT active"
    echo "$UFW_STATUS" | grep -q "deny (incoming)" \
        && ok "default deny incoming" \
        || bad "default incoming policy is not deny"
    echo "$UFW_STATUS" | grep -qE "^${SSH_PORT}/tcp\s+(LIMIT|ALLOW)" \
        && ok "SSH port ${SSH_PORT}/tcp is allowed/rate-limited" \
        || bad "no UFW rule for ${SSH_PORT}/tcp"
    echo "$UFW_STATUS" | grep -qiE "Logging: on" \
        && ok "UFW logging enabled" \
        || warn "UFW logging is off"
else
    bad "ufw is not installed"
fi

# ------------------------------------------------------------------ fail2ban -
hdr "fail2ban"
if command -v fail2ban-client >/dev/null; then
    if svc_active fail2ban; then
        ok "fail2ban service is active"
        if fail2ban-client status sshd &>/dev/null; then
            BANNED=$(fail2ban-client status sshd 2>/dev/null | awk -F':\t' '/Currently banned/{print $2}')
            ok "sshd jail enabled (currently banned: ${BANNED:-0})"
        else
            bad "sshd jail is not enabled"
        fi
    else
        bad "fail2ban service is NOT active"
    fi
else
    warn "fail2ban is not installed"
fi

# ------------------------------------------------------------------ CrowdSec -
if command -v cscli >/dev/null; then
    hdr "CrowdSec"
    svc_active crowdsec \
        && ok "crowdsec engine is active" \
        || bad "crowdsec engine is NOT active"
    svc_active crowdsec-firewall-bouncer \
        && ok "firewall bouncer service is active" \
        || bad "firewall bouncer is NOT active"
    BOUNCERS=$(cscli bouncers list -o raw 2>/dev/null | tail -n +2 | wc -l)
    (( BOUNCERS >= 1 )) \
        && ok "$BOUNCERS bouncer(s) registered with the local API" \
        || bad "no bouncers registered (remediation is not enforced)"
    DECISIONS=$(cscli decisions list -o raw 2>/dev/null | tail -n +2 | wc -l)
    echo "  [INFO] active ban decisions: $DECISIONS"
fi

# ------------------------------------------------------- unattended upgrades -
hdr "Automatic security updates"
AUTOCONF=/etc/apt/apt.conf.d/20auto-upgrades
if [[ -r "$AUTOCONF" ]] && grep -q 'Unattended-Upgrade "1"' "$AUTOCONF"; then
    ok "unattended-upgrades enabled in $AUTOCONF"
else
    bad "unattended-upgrades not enabled in $AUTOCONF"
fi
systemctl is-enabled --quiet apt-daily.timer 2>/dev/null \
    && systemctl is-enabled --quiet apt-daily-upgrade.timer 2>/dev/null \
    && ok "apt-daily timers enabled" \
    || warn "apt-daily / apt-daily-upgrade timers not both enabled"
LAST_UU=$(grep -h 'Packages that will be upgraded\|Starting unattended upgrades' /var/log/unattended-upgrades/unattended-upgrades.log 2>/dev/null | tail -1)
[[ -n "$LAST_UU" ]] && echo "  [INFO] last unattended-upgrades activity: $LAST_UU"

# ------------------------------------------------------------------ chrony ---
hdr "Time synchronization (chrony)"
if (( IS_CONTAINER )); then
    echo "  [INFO] container — clock is managed by the host; skipping"
elif svc_active chrony || svc_active chronyd; then
    ok "chrony service is active"
    LEAP=$(chronyc tracking 2>/dev/null | awk -F': ' '/^Leap status/{print $2}')
    if [[ "$LEAP" == "Normal" ]]; then
        OFFSET=$(chronyc tracking 2>/dev/null | awk -F': ' '/^System time/{print $2}')
        ok "clock synchronized (system time: ${OFFSET:-?})"
    else
        bad "clock NOT synchronized (leap status: ${LEAP:-unknown})"
    fi
    svc_active systemd-timesyncd \
        && warn "systemd-timesyncd is ALSO running — conflicts with chrony" \
        || ok "systemd-timesyncd is not running"
else
    bad "chrony service is NOT active"
fi

# ------------------------------------------------------------------ swap -----
hdr "Swap"
if (( IS_CONTAINER )); then
    echo "  [INFO] container — swap is managed by the host; skipping"
else
    if [[ -n "$(swapon --show --noheadings 2>/dev/null)" ]]; then
        ok "swap active: $(swapon --show --noheadings | awk '{print $1" ("$3")"}' | paste -sd', ' -)"
    else
        warn "no swap configured (fine if intentional / RAM is ample)"
    fi
    SWAPPINESS=$(sysctl -n vm.swappiness 2>/dev/null)
    [[ "$SWAPPINESS" == "10" ]] \
        && ok "vm.swappiness = 10" \
        || warn "vm.swappiness = ${SWAPPINESS:-?} (hardening sets 10)"
fi

# ------------------------------------------------------------------ MAC ------
hdr "Mandatory access control"
if (( IS_CONTAINER )); then
    echo "  [INFO] container — MAC confinement is applied by the host (Proxmox AppArmor profile); skipping"
elif command -v aa-status >/dev/null && aa-status --enabled 2>/dev/null; then
    ENFORCED=$(aa-status --enforced 2>/dev/null || echo 0)
    (( ENFORCED > 0 )) \
        && ok "AppArmor enabled — $ENFORCED profile(s) in enforce mode" \
        || warn "AppArmor enabled but no profiles in enforce mode"
elif command -v getenforce >/dev/null; then
    MODE=$(getenforce 2>/dev/null)
    case "$MODE" in
        Enforcing)  ok "SELinux is enforcing" ;;
        Permissive) warn "SELinux is permissive (not enforcing)" ;;
        *)          bad "SELinux is disabled" ;;
    esac
else
    warn "no MAC system (AppArmor/SELinux) detected"
fi

# ------------------------------------------------------------------ auditd ---
hdr "Audit daemon (auditd)"
if (( IS_CONTAINER )); then
    echo "  [INFO] container — the kernel audit subsystem is not namespaced; run auditd on the host"
elif svc_active auditd; then
    ok "auditd service is active"
    ENABLED=$(auditctl -s 2>/dev/null | awk '/^enabled/{print $2}')
    [[ "$ENABLED" == "1" || "$ENABLED" == "2" ]] \
        && ok "audit system enabled (enabled=$ENABLED)" \
        || bad "audit system not enabled (enabled=${ENABLED:-?})"
    RULES=$(auditctl -l 2>/dev/null | grep -vc '^No rules' || true)
    (( RULES >= 10 )) \
        && ok "$RULES audit rules loaded" \
        || bad "only ${RULES:-0} audit rules loaded (baseline expects 10+)"
else
    bad "auditd service is NOT active"
fi

# ------------------------------------------------------------------ sysctl ---
hdr "Kernel hardening (sysctl spot checks)"
check_sysctl() {  # check_sysctl <key> <expected>
    local val; val=$(sysctl -n "$1" 2>/dev/null)
    [[ "$val" == "$2" ]] \
        && ok "$1 = $2" \
        || bad "$1 = ${val:-unset}, expected $2"
}
check_sysctl net.ipv4.tcp_syncookies 1
check_sysctl net.ipv4.conf.all.rp_filter 1
check_sysctl net.ipv4.conf.all.accept_redirects 0
if (( IS_CONTAINER )); then
    echo "  [INFO] container — kernel-global sysctls (kernel.*, fs.*) are set on the host; skipping"
else
    check_sysctl kernel.randomize_va_space 2
    check_sysctl kernel.dmesg_restrict 1
    check_sysctl kernel.yama.ptrace_scope 1
    check_sysctl fs.suid_dumpable 0
fi

# ---------------------------------------------------------- file permissions -
hdr "Sensitive file permissions"
check_perm() {  # check_perm <path> <allowed modes regex> <owner:group>
    [[ -e "$1" ]] || return 0
    local mode owner
    mode=$(stat -c '%a' "$1"); owner=$(stat -c '%U:%G' "$1")
    if [[ "$mode" =~ ^($2)$ && "$owner" == "$3" ]]; then
        ok "$1 is $mode $owner"
    else
        bad "$1 is $mode $owner (expected mode $2, owner $3)"
    fi
}
check_perm /etc/shadow          "640|600|0" root:shadow
check_perm /etc/gshadow         "640|600|0" root:shadow
check_perm /etc/passwd          "644"       root:root
check_perm /etc/ssh/sshd_config "600"       root:root
check_perm /etc/sudoers         "440"       root:root
check_perm /boot/grub/grub.cfg  "600|400"   root:root

# ------------------------------------------------------------------ Docker ---
if command -v docker >/dev/null; then
    hdr "Docker"
    if svc_active docker; then
        ok "docker service is active"
        DJ=/etc/docker/daemon.json
        if [[ -r "$DJ" ]]; then
            grep -q '"no-new-privileges": true' "$DJ" \
                && ok "daemon.json: no-new-privileges enabled" \
                || warn "daemon.json: no-new-privileges not set"
            grep -q '"live-restore": true' "$DJ" \
                && ok "daemon.json: live-restore enabled" \
                || warn "daemon.json: live-restore not set"
            grep -q '"icc": false' "$DJ" \
                && ok "daemon.json: inter-container comms restricted (icc=false)" \
                || warn "daemon.json: icc not restricted"
        else
            warn "no /etc/docker/daemon.json (daemon hardening not applied)"
        fi
        if [[ -n "$ADMIN_USER" ]]; then
            id -nG "$ADMIN_USER" 2>/dev/null | grep -qw docker \
                && ok "$ADMIN_USER is in the docker group" \
                || warn "$ADMIN_USER is not in the docker group"
        fi
        EXPOSED=$(docker ps --format '{{.Names}}: {{.Ports}}' 2>/dev/null | grep -E '0\.0\.0\.0|\[::\]' || true)
        if [[ -n "$EXPOSED" ]]; then
            warn "containers publishing on all interfaces (bypasses UFW):"
            echo "$EXPOSED" | sed 's/^/         /'
        else
            ok "no containers publishing ports on all interfaces"
        fi
        [[ -x /opt/docker-bench-security/docker-bench-security.sh ]] \
            && echo "  [INFO] re-run CIS benchmark: cd /opt/docker-bench-security && sudo sh docker-bench-security.sh"
    else
        bad "docker is installed but the service is NOT active"
    fi
fi

# --------------------------------------------------------- pending updates ---
hdr "Patch status"
PENDING=$(apt-get -s dist-upgrade 2>/dev/null | grep -c '^Inst' || true)
SECURITY=$(apt-get -s dist-upgrade 2>/dev/null | grep '^Inst' | grep -ci 'securi' || true)
if (( SECURITY > 0 )); then
    warn "$SECURITY pending SECURITY update(s) ($PENDING total) — unattended-upgrades should apply them within 24h"
elif (( PENDING > 0 )); then
    ok "no pending security updates ($PENDING non-security updates pending)"
else
    ok "system fully up to date"
fi
[[ -f /var/run/reboot-required ]] \
    && warn "REBOOT REQUIRED: $(cat /var/run/reboot-required.pkgs 2>/dev/null | paste -sd', ' -)" \
    || ok "no reboot required"

# ------------------------------------------------------------------ Lynis ----
hdr "Lynis"
if command -v lynis >/dev/null; then
    if [[ $RUN_LYNIS -eq 1 ]]; then
        echo "  running fresh Lynis audit (a few minutes)..."
        lynis audit system --quick --no-colors >/dev/null 2>&1 || true
    fi
    if [[ -r /var/log/lynis-report.dat ]]; then
        IDX=$(grep -oP '^hardening_index=\K\d+' /var/log/lynis-report.dat || echo "?")
        WARNS=$(grep -c '^warning\[\]' /var/log/lynis-report.dat || echo 0)
        SUGG=$(grep -c '^suggestion\[\]' /var/log/lynis-report.dat || echo 0)
        AGE_DAYS=$(( ( $(date +%s) - $(stat -c %Y /var/log/lynis-report.dat) ) / 86400 ))
        if (( WARNS > 0 )); then
            warn "Lynis hardening index ${IDX}/100 with $WARNS warning(s), $SUGG suggestions (report ${AGE_DAYS}d old)"
        else
            ok "Lynis hardening index ${IDX}/100, no warnings, $SUGG suggestions (report ${AGE_DAYS}d old)"
        fi
        (( AGE_DAYS > 30 )) && [[ $RUN_LYNIS -eq 0 ]] \
            && echo "  [INFO] report is stale — re-run with --lynis for a fresh scan"
    else
        warn "no Lynis report found — run with --lynis"
    fi
else
    warn "lynis is not installed"
fi

# ---------------------------------------------------------------- summary ----
echo ""
echo "=============================================================="
printf " Audit complete: %d passed, %d warnings, %d FAILED\n" "$PASS" "$WARN" "$FAIL"
echo " Transcript appended to $LOG_FILE"
echo "=============================================================="
(( FAIL == 0 ))
