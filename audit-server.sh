#!/usr/bin/env bash
#
# audit-server.sh — lifecycle security audit for a server hardened with
# harden-server.sh (or a Debian LXC hardened with harden-lxc.sh).
# Safe to run repeatedly (cron-friendly); makes NO changes by default.
# Changes happen ONLY with the opt-in --remediate flag (see below).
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
#                     [--lynis-details] [--fix-script FILE]
#                     [--remediate [--dry-run]]
#
# Options:
#   --ssh-port <port>    expected SSH port (default 2222)
#   --user <name>        expected admin user (enables AllowUsers / group checks)
#   --lynis              also run a fresh 'lynis audit system --quick'
#   --lynis-details      print every Lynis warning AND suggestion with the
#                        test ID and a concrete remediation for each
#   --fix-script <path>  write the suggested remediation commands to a review-
#                        before-you-run shell script (nothing is executed)
#   --remediate          APPLY the fixes classified [auto] — idempotent changes
#                        that cannot cost you remote access. Findings classified
#                        [manual] (anything touching sshd, firewall defaults,
#                        key material, kernel cmdline, or needing a reboot) are
#                        never applied; their commands are printed for you.
#                        --remediate NEVER installs packages: it only corrects
#                        configuration of software that is already present.
#                        Adding tooling (fail2ban, CrowdSec, auditd, Docker,
#                        Lynis…) is harden-server.sh's job, not the auditor's.
#   --dry-run            with --remediate, print the commands that would run
#                        without executing any of them
#
# Output: [PASS]/[WARN]/[FAIL] per check, then a "Remediation guidance" section
# that repeats every WARN/FAIL with the exact commands to fix it, then a summary.
# Exit code: 0 = no failures, 1 = one or more FAILs (as observed BEFORE any
# remediation — re-run the audit afterwards to confirm the new state).
# A timestamped transcript is appended to /var/log/server-audit.log.

set -uo pipefail   # deliberately NOT -e: a failing check must not abort the audit

SSH_PORT=2222
ADMIN_USER=""
RUN_LYNIS=0
LYNIS_DETAILS=0
FIX_SCRIPT=""
REMEDIATE=0
DRY_RUN=0
LOG_FILE="/var/log/server-audit.log"
ORIG_ARGS=("$@")   # kept so the summary can echo back a runnable command line

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ssh-port)      SSH_PORT="$2"; shift 2 ;;
        --user)          ADMIN_USER="$2"; shift 2 ;;
        --lynis)         RUN_LYNIS=1; shift ;;
        --lynis-details) LYNIS_DETAILS=1; shift ;;
        --fix-script)    FIX_SCRIPT="$2"; shift 2 ;;
        --remediate)     REMEDIATE=1; shift ;;
        --dry-run)       DRY_RUN=1; shift ;;
        -h|--help)  sed -n '2,47p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)          echo "unknown argument: $1"; exit 2 ;;
    esac
done

if (( DRY_RUN )) && (( ! REMEDIATE )); then
    echo "note: --dry-run only has meaning with --remediate; the audit is read-only anyway"
fi

[[ $EUID -eq 0 ]] || { echo "ERROR: must run as root (sudo)"; exit 2; }

touch "$LOG_FILE" && chmod 600 "$LOG_FILE"
exec > >(tee -a "$LOG_FILE") 2>&1

PASS=0; WARN=0; FAIL=0

# Findings are recorded so the remediation section at the end can repeat every
# WARN/FAIL together with the commands that fix it. Records are
# "severity<US>message<US>class<US>remedy"; a unit separator keeps multi-line
# remedies intact.
US=$'\x1f'
FINDINGS=()
AUTO_FIXABLE=0
MANUAL_ONLY=0
FIXED=0
FIX_FAILED=0
FIX_SKIPPED=0

# warn/bad take two optional arguments:
#   $2  remediation block. Lines starting with '$ ' are shell commands (what
#       --remediate runs and --fix-script extracts); other lines are prose.
#   $3  safety class — 'auto' means the commands are idempotent and cannot cost
#       you remote access, so --remediate may run them. Default is 'manual':
#       anything touching sshd, firewall defaults, key material, the kernel
#       cmdline, package upgrades, or needing a reboot. When in doubt, manual.
#
# Hard rule: 'auto' never installs software. The auditor's job is to report and
# to correct configuration of what is already installed; deploying new tooling
# belongs to harden-server.sh. is_install_cmd() below enforces this at run time
# even if a check is misclassified.
record() {  # record <sev> <msg> <remedy> <class>
    local class="${4:-manual}"
    [[ -z "${3//[[:space:]]/}" ]] && class="none"
    case "$class" in
        auto)   AUTO_FIXABLE=$((AUTO_FIXABLE+1)) ;;
        manual) MANUAL_ONLY=$((MANUAL_ONLY+1)) ;;
    esac
    FINDINGS+=("$1${US}$2${US}${class}${US}${3-}")
}
ok()   { PASS=$((PASS+1)); printf '  [PASS] %s\n' "$1"; }
warn() { WARN=$((WARN+1)); printf '  [WARN] %s\n' "$1"; record WARN "$1" "${2-}" "${3-}"; }
bad()  { FAIL=$((FAIL+1)); printf '  [FAIL] %s\n' "$1"; record FAIL "$1" "${2-}" "${3-}"; }
info() { printf '  [INFO] %s\n' "$1"; }
hdr()  { printf '\n--- %s ---\n' "$*"; }

svc_active() { systemctl is-active --quiet "$1"; }

IS_CONTAINER=0
systemd-detect-virt --container --quiet 2>/dev/null && IS_CONTAINER=1

IS_PVE=0
[[ -d /etc/pve ]] && IS_PVE=1

echo "=============================================================="
echo " Server security audit — $(hostname) — $(date '+%F %T')"
(( IS_CONTAINER )) && echo " (container detected — host-managed subsystems will be skipped)"
(( IS_PVE ))       && echo " (Proxmox VE host detected — bridge-friendly exceptions applied)"
if (( REMEDIATE )); then
    (( DRY_RUN )) \
        && echo " MODE: audit + remediation DRY RUN (still makes no changes)" \
        || echo " MODE: audit + APPLY [auto] fixes — changes will be made after the audit"
else
    echo " MODE: read-only audit (pass --remediate to apply the safe fixes)"
fi
echo "=============================================================="

# ------------------------------------------------------------------ SSH ------
hdr "SSH daemon"
if svc_active ssh || svc_active sshd; then
    ok "sshd service is active"
    SSHD_T=$(sshd -T 2>/dev/null)
    get() { echo "$SSHD_T" | awk -v k="$1" '$1==k {sub($1 FS,""); print; exit}'; }

    # All sshd remediation lands in one drop-in so it survives package upgrades.
    SSHD_DROPIN=/etc/ssh/sshd_config.d/99-hardening.conf
    # sshd resolves the FIRST value it sees, so a low-numbered drop-in beats
    # 99-hardening.conf. Appending without checking is how a "fix" silently
    # does nothing — always locate the current owner of the directive first.
    SSH_PRECEDENCE="FIRST-VALUE-WINS: unlike sysctl, sshd keeps the first value it reads and
ignores every later one. Debian puts 'Include /etc/ssh/sshd_config.d/*.conf' at
the TOP of sshd_config, so drop-ins beat the main file — but among drop-ins the
LOWEST-numbered file wins. Find who owns the setting before editing:
\$ sudo grep -rniE '^[[:space:]]*(PermitRootLogin|PasswordAuthentication|Port|AllowUsers)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/
If a file sorting before 99-hardening.conf sets it, fix that file — or name your
override 00-hardening.conf so it is read first. Appending to 99-hardening.conf
when 50-cloud-init.conf already set the value changes nothing."
    SSH_RELOAD="Validate, reload, and confirm the EFFECTIVE value (keep your current session
open until you have logged in again on a second terminal):
\$ sudo sshd -t && sudo systemctl restart ssh
\$ sudo sshd -T | grep -iE 'permitrootlogin|passwordauthentication|^port|allowusers'"

    [[ "$(get port)" == "$SSH_PORT" ]] \
        && ok "SSH port is $SSH_PORT" \
        || bad "SSH port is '$(get port)', expected $SSH_PORT" \
"Either the audit was given the wrong --ssh-port, or sshd moved. To set it:
\$ sudo sed -ri '/^Port /d' $SSHD_DROPIN
\$ echo 'Port $SSH_PORT' | sudo tee -a $SSHD_DROPIN
Open the new port in UFW (and in the Proxmox/cloud firewall) BEFORE restarting:
\$ sudo ufw limit ${SSH_PORT}/tcp comment 'SSH'
$SSH_RELOAD"

    [[ "$(get permitrootlogin)" == "no" ]] \
        && ok "root login disabled" \
        || bad "PermitRootLogin is '$(get permitrootlogin)', expected no" \
"Note AllowUsers already restricts who may log in, so root is likely refused
today regardless — but 'yes' means one AllowUsers edit away from remote root.
Confirm you can sudo from your admin account first, then:
\$ sudo sed -ri '/^[[:space:]]*PermitRootLogin/d' $SSHD_DROPIN
\$ echo 'PermitRootLogin no' | sudo tee -a $SSHD_DROPIN
$SSH_PRECEDENCE
$SSH_RELOAD"

    [[ "$(get passwordauthentication)" == "no" ]] \
        && ok "password authentication disabled" \
        || bad "PasswordAuthentication is '$(get passwordauthentication)', expected no" \
"Passwords are brute-forceable; keys are not. fail2ban/CrowdSec raise the cost of
a guessing attack but do not remove it — a leaked or reused password still works
on the first try. Verify key login works from a second terminal first, then:
\$ sudo sed -ri '/^[[:space:]]*PasswordAuthentication/d' $SSHD_DROPIN
\$ echo 'PasswordAuthentication no' | sudo tee -a $SSHD_DROPIN
$SSH_PRECEDENCE
Cloud images commonly ship 50-cloud-init.conf with 'PasswordAuthentication yes',
which wins over 99-hardening.conf — delete that line or the file.
$SSH_RELOAD"

    [[ "$(get pubkeyauthentication)" == "yes" ]] \
        && ok "public-key authentication enabled" \
        || bad "PubkeyAuthentication is '$(get pubkeyauthentication)', expected yes" \
"\$ echo 'PubkeyAuthentication yes' | sudo tee -a $SSHD_DROPIN
$SSH_RELOAD"

    [[ "$(get kbdinteractiveauthentication)" == "no" ]] \
        && ok "keyboard-interactive auth disabled" \
        || warn "KbdInteractiveAuthentication is '$(get kbdinteractiveauthentication)'" \
"Leaving this on exposes PAM-based password prompts even with
PasswordAuthentication no. Unless you use 2FA via PAM (e.g. Google
Authenticator / Duo), disable it:
\$ echo 'KbdInteractiveAuthentication no' | sudo tee -a $SSHD_DROPIN
$SSH_RELOAD"

    if [[ -n "$ADMIN_USER" ]]; then
        grep -qiE "^allowusers .*\b$ADMIN_USER\b" <<<"$SSHD_T" \
            && ok "AllowUsers restricted to include $ADMIN_USER" \
            || warn "AllowUsers does not list $ADMIN_USER (or is unset)" \
"Without AllowUsers, every account with a shell and a key can log in.
List all intended SSH users on one line (space-separated) — omitting one
locks it out:
\$ sudo sed -ri '/^AllowUsers/d' $SSHD_DROPIN
\$ echo 'AllowUsers $ADMIN_USER' | sudo tee -a $SSHD_DROPIN
$SSH_RELOAD"
    fi

    grep -q ":${SSH_PORT} " <<<"$(ss -tlnp 2>/dev/null)" \
        && ok "sshd is listening on port $SSH_PORT" \
        || bad "nothing listening on port $SSH_PORT" \
"sshd is running but not bound where expected — usually a stale config, a
ListenAddress limited to one IP, or socket activation (ssh.socket) on
Ubuntu 22.10+ overriding the Port directive:
\$ sudo ss -tlnp | grep sshd
\$ sudo systemctl status ssh.socket
If ssh.socket is active, set the port there or disable it:
\$ sudo systemctl disable --now ssh.socket && sudo systemctl restart ssh"
else
    bad "sshd service is NOT active" \
"Remote administration is down — fix this from console/KVM, not SSH:
\$ sudo systemctl status ssh --no-pager -l
\$ sudo sshd -t
\$ sudo systemctl restart ssh
'sshd -t' prints the exact offending line if a config edit broke startup."
fi

# ------------------------------------------------------------------ admin user
if [[ -n "$ADMIN_USER" ]]; then
    hdr "Admin user: $ADMIN_USER"
    if id "$ADMIN_USER" &>/dev/null; then
        ok "user exists"
        grep -qw sudo <<<"$(id -nG "$ADMIN_USER")" \
            && ok "member of sudo group" \
            || bad "NOT in sudo group" \
"With root SSH login disabled, this account cannot escalate — you are one
logout away from having no admin path except console:
\$ sudo usermod -aG sudo $ADMIN_USER
The new group only applies to new logins; re-login and verify:
\$ sudo -l" auto
        AK="$(getent passwd "$ADMIN_USER" | cut -d: -f6)/.ssh/authorized_keys"
        [[ -s "$AK" ]] \
            && ok "authorized_keys present ($(grep -c '^ssh-\|^ecdsa-' "$AK" 2>/dev/null || echo '?') key(s))" \
            || bad "authorized_keys missing or empty at $AK" \
"Key-only auth with no key means no login. From your workstation:
\$ ssh-copy-id -p $SSH_PORT $ADMIN_USER@$(hostname -I 2>/dev/null | awk '{print $1}')
Or paste the key manually and fix ownership:
\$ sudo install -d -m 700 -o $ADMIN_USER -g $ADMIN_USER $(dirname "$AK")
\$ sudo chmod 600 $AK && sudo chown $ADMIN_USER:$ADMIN_USER $AK"
    else
        bad "user does not exist" \
"Either --user was given the wrong name, or the account was removed.
Check what admin accounts exist before creating anything:
\$ getent group sudo
\$ sudo useradd -m -s /bin/bash -G sudo $ADMIN_USER   # only if truly missing"
    fi
    # Locking root is safe on a normal server once sudo works, but on a Proxmox
    # VE host root@pam IS the web-UI login — never auto-apply it there.
    ROOTLOCK_CLASS=auto
    ROOTLOCK_NOTE=""
    if (( IS_PVE )); then
        ROOTLOCK_CLASS=manual
        ROOTLOCK_NOTE="
This is a Proxmox VE host: 'root@pam' authenticates against the Linux root
password, so locking it can lock you out of the web UI and 'pvesh'. Prefer
creating a separate PVE user with TFA and leaving the root password set, or
verify web-UI access with an alternative admin user first."
    fi
    [[ "$(passwd -S root 2>/dev/null | awk '{print $2}')" == L* ]] \
        && ok "root account password is locked" \
        || warn "root account password is NOT locked" \
"A root password is a credential you are not rotating and not monitoring;
locking it removes that attack surface while leaving 'sudo -i' and
console/single-user recovery intact. SSH root login is already disabled, so
this only closes the console/su path.
\$ sudo passwd -l root
\$ sudo passwd -S root      # expect 'root L ...'
Confirm working sudo (\`sudo -l\`) AND out-of-band console access
(Proxmox/iDRAC/cloud serial console) before locking. Reverse with
\`sudo passwd -u root\`.$ROOTLOCK_NOTE" "$ROOTLOCK_CLASS"
fi

# ------------------------------------------------------------------ UFW ------
hdr "Firewall (UFW)"
if command -v ufw >/dev/null; then
    UFW_STATUS=$(ufw status verbose 2>/dev/null)
    grep -q "Status: active" <<<"$UFW_STATUS" \
        && ok "UFW is active" \
        || bad "UFW is NOT active" \
"Every listening service is exposed. Add the SSH rule FIRST, then enable —
'ufw enable' applies the default-deny policy immediately:
\$ sudo ufw limit ${SSH_PORT}/tcp comment 'SSH'
\$ sudo ufw --force enable
\$ sudo ufw status verbose"
    grep -q "deny (incoming)" <<<"$UFW_STATUS" \
        && ok "default deny incoming" \
        || bad "default incoming policy is not deny" \
"An allow-by-default firewall protects nothing. Confirm your allow rules
cover everything you need (\`sudo ufw status numbered\`), then:
\$ sudo ufw default deny incoming
\$ sudo ufw default allow outgoing
\$ sudo ufw reload"
    grep -qE "^${SSH_PORT}/tcp\s+(LIMIT|ALLOW)" <<<"$UFW_STATUS" \
        && ok "SSH port ${SSH_PORT}/tcp is allowed/rate-limited" \
        || bad "no UFW rule for ${SSH_PORT}/tcp" \
"You are currently reachable only because of a stale connection or a
higher-precedence rule — a 'ufw reload' could lock you out:
\$ sudo ufw limit ${SSH_PORT}/tcp comment 'SSH'
\$ sudo ufw status numbered
'limit' rate-limits to 6 connections/30s per source; use 'allow' if a
backup/CI job opens many parallel SSH sessions." auto
    grep -qiE "Logging: on" <<<"$UFW_STATUS" \
        && ok "UFW logging enabled" \
        || warn "UFW logging is off" \
"Without logs you cannot tell a scan from an outage after the fact:
\$ sudo ufw logging on
Use 'ufw logging low' if the default level is too chatty; watch it with
'sudo tail -f /var/log/ufw.log'." auto
else
    bad "ufw is not installed" \
"No host firewall from this suite's perspective. Check whether something else is
filtering before you add one:
  sudo iptables -S | head -20 ; sudo nft list ruleset | head -20
$( (( IS_PVE )) && echo "On this Proxmox VE host the built-in pve-firewall is the natural choice —
verify it is enabled at Datacenter -> Firewall and per-node, and treat this FAIL
as accepted. Do not run pve-firewall and UFW together without testing." || echo "To add UFW (out of scope for --remediate — installing software is the
hardening script's job):
  sudo apt-get install -y ufw
  sudo ufw limit ${SSH_PORT}/tcp comment 'SSH'   # ALWAYS before enabling
  sudo ufw default deny incoming && sudo ufw default allow outgoing
  sudo ufw --force enable" )"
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
            bad "sshd jail is not enabled" \
"fail2ban is running but watching nothing. Create a local jail (never edit
jail.conf — it is replaced on upgrade):
\$ printf '[sshd]\nenabled = true\nport = $SSH_PORT\nbackend = systemd\nmaxretry = 4\nfindtime = 10m\nbantime = 1h\n' | sudo tee /etc/fail2ban/jail.d/sshd.local
\$ sudo systemctl restart fail2ban && sudo fail2ban-client status sshd
Add 'ignoreip = 127.0.0.1/8 <your-admin-subnet>' if you connect from a fixed
range and do not want to risk banning yourself." auto
        fi
    else
        bad "fail2ban service is NOT active" \
"\$ sudo systemctl enable --now fail2ban
A crash-loop is almost always a bad regex or a missing log path — check
'sudo fail2ban-client -d' and 'sudo journalctl -u fail2ban -n 50 --no-pager'." auto
    fi
else
    warn "fail2ban is not installed" \
"Nothing is rate-limiting credential stuffing beyond UFW's 'limit' rule.
Installing tooling is out of scope for the auditor — deploy it with the
hardening script (which also writes the sshd jail), or by hand:
  sudo ./harden-server.sh --user ${ADMIN_USER:-<admin>} --pubkey-file <key.pub>
  # or: sudo apt-get install -y fail2ban && sudo systemctl enable --now fail2ban
Accepted risk if you run CrowdSec instead — this audit checks for that too."
fi

# ------------------------------------------------------------------ CrowdSec -
if command -v cscli >/dev/null; then
    hdr "CrowdSec"
    svc_active crowdsec \
        && ok "crowdsec engine is active" \
        || bad "crowdsec engine is NOT active" \
"\$ sudo systemctl enable --now crowdsec
Then confirm it is parsing logs: 'sudo cscli metrics'; on failure read
'sudo journalctl -u crowdsec -n 50 --no-pager'." auto
    # Only offer to start the bouncer if its unit is already installed; the
    # auditor never installs the package.
    if grep -q crowdsec-firewall-bouncer <<<"$(systemctl list-unit-files 'crowdsec-firewall-bouncer*' 2>/dev/null)"; then
        BOUNCER_FIX="The unit is installed but not running:
\$ sudo systemctl enable --now crowdsec-firewall-bouncer
\$ sudo cscli bouncers list"
        BOUNCER_CLASS=auto
    else
        BOUNCER_FIX="The bouncer package is not installed, so nothing enforces CrowdSec's
decisions. Install it with the hardening script (--crowdsec) or by hand:
  sudo apt-get install -y crowdsec-firewall-bouncer-iptables
  sudo systemctl enable --now crowdsec-firewall-bouncer"
        BOUNCER_CLASS=manual
    fi
    svc_active crowdsec-firewall-bouncer \
        && ok "firewall bouncer service is active" \
        || bad "firewall bouncer is NOT active" \
"CrowdSec is detecting attacks but nothing is blocking them.
$BOUNCER_FIX" "$BOUNCER_CLASS"
    BOUNCERS=$(cscli bouncers list -o raw 2>/dev/null | tail -n +2 | wc -l)
    (( BOUNCERS >= 1 )) \
        && ok "$BOUNCERS bouncer(s) registered with the local API" \
        || bad "no bouncers registered (remediation is not enforced)" \
"Register the local bouncer and give it the key:
\$ sudo cscli bouncers add local-firewall-bouncer
Put the printed key in /etc/crowdsec/bouncers/*.yaml (api_key:), then:
\$ sudo systemctl restart crowdsec-firewall-bouncer"
    DECISIONS=$(cscli decisions list -o raw 2>/dev/null | tail -n +2 | wc -l)
    info "active ban decisions: $DECISIONS"
fi

# ------------------------------------------------------- unattended upgrades -
hdr "Automatic security updates"
AUTOCONF=/etc/apt/apt.conf.d/20auto-upgrades
if [[ -r "$AUTOCONF" ]] && grep -q 'Unattended-Upgrade "1"' "$AUTOCONF"; then
    ok "unattended-upgrades enabled in $AUTOCONF"
elif command -v unattended-upgrade >/dev/null; then
    # Package is present, only the periodic config is missing — safe to write.
    bad "unattended-upgrades not enabled in $AUTOCONF" \
"Security patches are not being applied automatically — the single highest-value
control on an internet-facing host. The package IS installed, so only this
config is missing:
\$ printf 'APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n' | sudo tee $AUTOCONF
Confirm with 'sudo unattended-upgrade --dry-run --debug | tail -20'.
Check which origins are allowed in /etc/apt/apt.conf.d/50unattended-upgrades —
on Proxmox you may want the pve-no-subscription/enterprise origin listed." auto
else
    bad "unattended-upgrades is not installed and not enabled" \
"Security patches are not being applied automatically. Installing is out of
scope for the auditor — use the hardening script, or:
  sudo apt-get install -y unattended-upgrades
  printf 'APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n' | sudo tee $AUTOCONF"
fi
systemctl is-enabled --quiet apt-daily.timer 2>/dev/null \
    && systemctl is-enabled --quiet apt-daily-upgrade.timer 2>/dev/null \
    && ok "apt-daily timers enabled" \
    || warn "apt-daily / apt-daily-upgrade timers not both enabled" \
"The config is in place but nothing triggers it:
\$ sudo systemctl enable --now apt-daily.timer apt-daily-upgrade.timer
Verify with \"systemctl list-timers 'apt-daily*' --no-pager\"." auto
LAST_UU=$(grep -h 'Packages that will be upgraded\|Starting unattended upgrades' /var/log/unattended-upgrades/unattended-upgrades.log 2>/dev/null | tail -1)
[[ -n "$LAST_UU" ]] && info "last unattended-upgrades activity: $LAST_UU"

# ------------------------------------------------------------------ chrony ---
hdr "Time synchronization (chrony)"
if (( IS_CONTAINER )); then
    info "container — clock is managed by the host; skipping"
elif svc_active chrony || svc_active chronyd; then
    ok "chrony service is active"
    LEAP=$(chronyc tracking 2>/dev/null | awk -F': ' '/^Leap status/{print $2}')
    if [[ "$LEAP" == "Normal" ]]; then
        OFFSET=$(chronyc tracking 2>/dev/null | awk -F': ' '/^System time/{print $2}')
        ok "clock synchronized (system time: ${OFFSET:-?})"
    else
        bad "clock NOT synchronized (leap status: ${LEAP:-unknown})" \
"Skewed clocks break TLS validation, TOTP/2FA, Kerberos, and make log
correlation during an incident unreliable:
\$ chronyc sources -v
\$ chronyc tracking
\$ sudo chronyc makestep      # step the clock now instead of slewing
If all sources show '?', UDP/123 outbound is blocked or the pool is unreachable."
    fi
    svc_active systemd-timesyncd \
        && warn "systemd-timesyncd is ALSO running — conflicts with chrony" \
"Two NTP clients fighting over the clock cause sawtooth drift:
\$ sudo systemctl disable --now systemd-timesyncd
\$ sudo systemctl mask systemd-timesyncd" auto \
        || ok "systemd-timesyncd is not running"
elif command -v chronyd >/dev/null || command -v chronyc >/dev/null; then
    bad "chrony is installed but the service is NOT active" \
"\$ sudo systemctl enable --now chrony
Verify with 'chronyc tracking'. If it refuses to start, another NTP client
(systemd-timesyncd, ntpd, openntpd) may hold UDP/123 — check
'sudo journalctl -u chrony -n 30 --no-pager'." auto
else
    bad "chrony is not installed" \
"The clock is unmanaged, or another NTP implementation is in use. Check first:
  timedatectl status          # 'System clock synchronized: yes' + which service
If systemd-timesyncd is doing the job, treat this FAIL as accepted. Otherwise
install chrony via the hardening script, or:
  sudo apt-get install -y chrony && sudo systemctl enable --now chrony"
fi

# ------------------------------------------------------------------ swap -----
hdr "Swap"
if (( IS_CONTAINER )); then
    info "container — swap is managed by the host; skipping"
else
    if [[ -n "$(swapon --show --noheadings 2>/dev/null)" ]]; then
        ok "swap active: $(swapon --show --noheadings | awk '{print $1" ("$3")"}' | paste -sd', ' -)"
    else
        warn "no swap configured (fine if intentional / RAM is ample)" \
"Without swap, a memory spike gets the OOM killer instead of degraded
performance. If you want a swap file (skip on hosts with ZFS ARC — put swap
on a non-ZFS device there):
\$ sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
\$ sudo mkswap /swapfile && sudo swapon /swapfile
\$ echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
Accepted risk if this is deliberate (e.g. a Kubernetes node)."
    fi
    SWAPPINESS=$(sysctl -n vm.swappiness 2>/dev/null)
    [[ "$SWAPPINESS" == "10" ]] \
        && ok "vm.swappiness = 10" \
        || warn "vm.swappiness = ${SWAPPINESS:-?} (hardening sets 10)" \
"Tuning only, not a security control — the Debian default of 60 makes the kernel
swap out anonymous pages early, which hurts latency on a host with ample RAM
(and thrashes ZFS-backed swap). Find what sets it today with
'grep -rn vm.swappiness /etc/sysctl.conf /etc/sysctl.d/ /usr/lib/sysctl.d/',
then set it persistently:
\$ echo 'vm.swappiness = 10' | sudo tee /etc/sysctl.d/99-hardening-swap.conf
\$ sudo sysctl --system >/dev/null && sysctl -n vm.swappiness
If /etc/sysctl.d/99-hardening.conf already sets it, a later-sorting file or a
runtime 'sysctl -w' is overriding — the grep above shows which file wins." auto
fi

# ------------------------------------------------------------------ MAC ------
hdr "Mandatory access control"
if (( IS_CONTAINER )); then
    info "container — MAC confinement is applied by the host (Proxmox AppArmor profile); skipping"
elif command -v aa-status >/dev/null && aa-status --enabled 2>/dev/null; then
    ENFORCED=$(aa-status --enforced 2>/dev/null || echo 0)
    (( ENFORCED > 0 )) \
        && ok "AppArmor enabled — $ENFORCED profile(s) in enforce mode" \
        || warn "AppArmor enabled but no profiles in enforce mode" \
"Profiles in complain mode log violations but block nothing:
\$ sudo aa-status
\$ sudo apt-get install -y apparmor-profiles apparmor-utils
\$ sudo aa-enforce /etc/apparmor.d/*
Enforce selectively if a service breaks: 'sudo aa-complain /etc/apparmor.d/<profile>'."
elif command -v getenforce >/dev/null; then
    MODE=$(getenforce 2>/dev/null)
    case "$MODE" in
        Enforcing)  ok "SELinux is enforcing" ;;
        Permissive) warn "SELinux is permissive (not enforcing)" \
"\$ sudo grep -c 'denied' /var/log/audit/audit.log   # review what WOULD break
\$ sudo setenforce 1
Make it persistent in /etc/selinux/config (SELINUX=enforcing), then reboot." ;;
        *)          bad "SELinux is disabled" \
"Set SELINUX=enforcing in /etc/selinux/config and reboot. Expect to relabel:
\$ sudo touch /.autorelabel && sudo reboot
Go through permissive mode first on a system with existing workloads." ;;
    esac
else
    warn "no MAC system (AppArmor/SELinux) detected" \
"Without AppArmor/SELinux, a compromised service has the full privileges of
its user rather than a confined profile:
\$ sudo apt-get install -y apparmor apparmor-profiles apparmor-utils
\$ sudo systemctl enable --now apparmor
On Debian/Ubuntu AppArmor needs 'apparmor=1 security=apparmor' on the kernel
cmdline (GRUB_CMDLINE_LINUX_DEFAULT) if it was explicitly disabled there."
fi

# ------------------------------------------------------------------ auditd ---
hdr "Audit daemon (auditd)"
if (( IS_CONTAINER )); then
    info "container — the kernel audit subsystem is not namespaced; run auditd on the host"
elif svc_active auditd; then
    ok "auditd service is active"
    ENABLED=$(auditctl -s 2>/dev/null | awk '/^enabled/{print $2}')
    [[ "$ENABLED" == "1" || "$ENABLED" == "2" ]] \
        && ok "audit system enabled (enabled=$ENABLED)" \
        || bad "audit system not enabled (enabled=${ENABLED:-?})" \
"The daemon is up but the kernel audit subsystem is switched off, so no events
are being recorded:
\$ sudo auditctl -e 1
\$ sudo auditctl -s
If a rules file sets '-e 2' (immutable) the value cannot change until reboot;
check /etc/audit/rules.d/ and 'grep -r audit=0 /etc/default/grub'."
    RULES=$(auditctl -l 2>/dev/null | grep -vc '^No rules' || true)
    if (( RULES >= 10 )); then
        ok "$RULES audit rules loaded"
    else
        # Two very different causes: real rules exist on disk but were never
        # loaded (safe to load now), or there are none (the baseline ruleset is
        # harden-auditd.sh's job, not the auditor's).
        #
        # Count actual watch/syscall lines, not files: Debian ships a non-empty
        # rules.d/audit.rules containing only -D/-b/-f, so a file-existence test
        # would wrongly promise that 'augenrules --load' fixes this.
        RULE_FILES=$(cat /etc/audit/rules.d/*.rules 2>/dev/null \
                     | grep -cE '^[[:space:]]*-[wa][[:space:]]' || true)
        RULE_FILES=${RULE_FILES:-0}
        AUDIT_IMMUTABLE=""
        [[ "$(auditctl -s 2>/dev/null | awk '/^enabled/{print $2}')" == "2" ]] \
            && AUDIT_IMMUTABLE="
NOTE: the audit system is in immutable mode (enabled=2) — rules cannot be
changed until the next reboot. Stage the file now, reboot to apply."
        if (( RULE_FILES > 0 )); then
            bad "only ${RULES:-0} audit rules loaded, but /etc/audit/rules.d defines $RULE_FILES" \
"The rules are on disk but not in the kernel — usually a syntax error (augenrules
stops at the first bad line), a rule naming a path this host does not have, or
the daemon starting before the rules were written. Check, then load:
\$ sudo augenrules --check
\$ sudo augenrules --load
\$ sudo auditctl -l | wc -l
BEWARE: 'augenrules --load' prints 'No change' and exits 0 when the compiled
ruleset already matches /etc/audit/audit.rules — it will happily leave you at
zero rules. If the count is still 0, load the compiled file directly:
\$ sudo auditctl -R /etc/audit/audit.rules
Then read 'sudo journalctl -u auditd -n 30 --no-pager'.$AUDIT_IMMUTABLE" auto
        else
            bad "auditd is running but no rules are defined in /etc/audit/rules.d" \
"Nothing is being recorded, so there is no trail of privileged activity. Note a
stock Debian rules.d/audit.rules is NOT empty — it holds only -D/-b/-f, which
is why 'augenrules --load' reports 'No change' and changes nothing here.
Writing a ruleset is out of scope for the auditor; use the standalone script,
which installs the baseline, loads it, and verifies it actually took:
  sudo ./harden-auditd.sh              # add --quiet-rules on a busy container host
  sudo ./harden-auditd.sh --dry-run    # to see it first
Rules must live in /etc/audit/rules.d/*.rules to survive a reboot — anything
added with 'auditctl -w' by hand is lost on restart.$AUDIT_IMMUTABLE"
        fi
    fi
elif command -v auditctl >/dev/null; then
    bad "auditd is installed but the service is NOT active" \
"Nothing is recording privileged activity — this is what you need after an
incident, and it cannot be reconstructed retroactively:
\$ sudo systemctl enable --now auditd
Then confirm rules loaded: 'sudo auditctl -l | wc -l'." auto
else
    bad "auditd is not installed" \
"No record of privileged activity (sudo, identity changes, sshd config edits) —
and it cannot be reconstructed after the fact. Installing is out of scope for
the auditor; deploy it with the hardening script, which also ships the baseline
rule set:
  sudo ./harden-server.sh --user ${ADMIN_USER:-<admin>} --pubkey-file <key.pub>
  # or: sudo apt-get install -y auditd audispd-plugins"
fi

# ------------------------------------------------------------------ sysctl ---
hdr "Kernel hardening (sysctl spot checks)"
# Remediation writes to a file that sorts AFTER 99-hardening.conf so it wins,
# rather than editing the file the hardening script owns.
SYSCTL_FIX=/etc/sysctl.d/99-zz-audit-remediation.conf
sysctl_remedy() {  # sysctl_remedy <key> <expected>
    local key_esc="${1//./\\.}"
    printf '%s\n' \
"Set it persistently (a runtime 'sysctl -w' is lost on reboot):
\$ sudo touch $SYSCTL_FIX && sudo chmod 644 $SYSCTL_FIX && sudo sed -ri '/^[[:space:]]*${key_esc}[[:space:]]*=/d' $SYSCTL_FIX
\$ echo '$1 = $2' | sudo tee -a $SYSCTL_FIX
\$ sudo sysctl --system >/dev/null && sysctl -n $1
If some other file is setting it, this shows which:
grep -rn '$1' /etc/sysctl.conf /etc/sysctl.d/ /usr/lib/sysctl.d/ /run/sysctl.d/"
}
check_sysctl() {  # check_sysctl <key> <expected> [extra prose]
    local val; val=$(sysctl -n "$1" 2>/dev/null)
    if [[ "$val" == "$2" ]]; then
        ok "$1 = $2"
    else
        bad "$1 = ${val:-unset}, expected $2" "${3:+$3
}$(sysctl_remedy "$1" "$2")" auto
    fi
}
check_sysctl net.ipv4.tcp_syncookies 1 \
    "Without SYN cookies a SYN flood exhausts the accept queue and the host
stops accepting new TCP connections."
check_sysctl net.ipv4.conf.all.accept_redirects 0 \
    "ICMP redirects let an on-path attacker rewrite your routing table."

# rp_filter: 1 = strict, 2 = loose. Debian/systemd's own
# /usr/lib/sysctl.d/50-default.conf ships 2, and loose mode is often REQUIRED on
# hosts that route asymmetrically (multiple uplinks, VPNs, Proxmox bridges), so
# 2 is a warning with context — not a failure.
RP_FILTER=$(sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null)
case "$RP_FILTER" in
    1) ok "net.ipv4.conf.all.rp_filter = 1 (strict)" ;;
    2) if (( IS_PVE )); then
           ok "net.ipv4.conf.all.rp_filter = 2 (loose) — correct on a Proxmox VE host"
       else
       warn "net.ipv4.conf.all.rp_filter = 2 (loose) — hardening baseline sets 1" \
"Loose mode only drops packets with no route back at all; strict mode also drops
packets arriving on the 'wrong' interface, which is the anti-spoofing behaviour
the baseline wants. 2 is Debian's default (/usr/lib/sysctl.d/50-default.conf),
so seeing it means /etc/sysctl.d/99-hardening.conf is absent or overridden:
grep -rn rp_filter /etc/sysctl.conf /etc/sysctl.d/ /usr/lib/sysctl.d/
Keep 2 if this host has multiple uplinks, VPN tunnels, or bridges with
asymmetric return paths; otherwise move to 1.
When you have confirmed the routing is symmetric:
\$ sudo touch $SYSCTL_FIX && sudo chmod 644 $SYSCTL_FIX
\$ printf 'net.ipv4.conf.all.rp_filter = 1\nnet.ipv4.conf.default.rp_filter = 1\n' | sudo tee -a $SYSCTL_FIX
\$ sudo sysctl --system >/dev/null && sysctl -n net.ipv4.conf.all.rp_filter
Test connectivity to every guest/network before you log out."
       fi ;;
    *) # On a PVE host the fix is 2, not 1: strict mode blackholes the return
       # path of bridged guests, a second uplink or a VPN.
       RP_WANT=$(( IS_PVE ? 2 : 1 ))
       bad "net.ipv4.conf.all.rp_filter = ${RP_FILTER:-unset}, expected $RP_WANT" \
"0 disables reverse-path filtering entirely — the host will accept obviously
spoofed source addresses.
$(sysctl_remedy net.ipv4.conf.all.rp_filter "$RP_WANT")" auto ;;
esac

if (( IS_CONTAINER )); then
    info "container — kernel-global sysctls (kernel.*, fs.*) are set on the host; skipping"
else
    check_sysctl kernel.randomize_va_space 2 \
        "ASLR off makes memory-corruption bugs far easier to exploit reliably."
    check_sysctl kernel.dmesg_restrict 1 \
        "An unprivileged user can read the kernel ring buffer (addresses, device
layout) — useful reconnaissance after a low-privilege foothold."
    check_sysctl kernel.yama.ptrace_scope 1 \
        "Without this, any process of the same user can ptrace any other and
scrape its memory (SSH agents, secrets in env)."
    check_sysctl fs.suid_dumpable 0 \
        "Core dumps from setuid programs can contain credentials."
fi

# ---------------------------------------------------------- file permissions -
hdr "Sensitive file permissions"
check_perm() {  # check_perm <path> <allowed modes regex> <owner:group> [why]
    [[ -e "$1" ]] || return 0
    local mode owner target_mode
    mode=$(stat -c '%a' "$1"); owner=$(stat -c '%U:%G' "$1")
    if [[ "$mode" =~ ^($2)$ && "$owner" == "$3" ]]; then
        ok "$1 is $mode $owner"
    else
        target_mode="${2%%|*}"   # first alternative is the preferred mode
        bad "$1 is $mode $owner (expected mode $2, owner $3)" \
"${4:+$4
}\$ sudo chmod $target_mode $1
\$ sudo chown $3 $1
\$ stat -c '%a %U:%G %n' $1
Reversible: the current state is $mode $owner." auto
    fi
}
check_perm /etc/shadow          "640|600|0" root:shadow \
    "Hashes here are directly crackable offline if any non-root user can read them."
check_perm /etc/gshadow         "640|600|0" root:shadow
check_perm /etc/passwd          "644"       root:root \
    "Must stay world-readable (name lookups) but must NOT be world-writable."
check_perm /etc/ssh/sshd_config "600"       root:root \
    "World-readable sshd config hands any local account your exact SSH policy —
port, allowed users, key paths, enabled auth methods — which is the first thing
a foothold looks for. 644 is the Debian package default, so this file has simply
never been tightened (or was replaced by a package upgrade). Also tighten the
drop-ins: sudo chmod 600 /etc/ssh/sshd_config.d/*.conf"
check_perm /etc/sudoers         "440"       root:root \
    "Never edit with a plain editor — use 'sudo visudo' so a syntax error cannot
lock out sudo entirely."
check_perm /boot/grub/grub.cfg  "600|400"   root:root \
    "Readable grub.cfg exposes kernel cmdline and any bootloader password hash."

# ------------------------------------------------------------------ Docker ---
if command -v docker >/dev/null; then
    hdr "Docker"
    if svc_active docker; then
        ok "docker service is active"
        DJ=/etc/docker/daemon.json
        # Any daemon.json change needs a daemon restart, which restarts
        # containers unless live-restore is already on — always manual.
        DOCKER_RESTART="Apply with 'sudo systemctl restart docker' during a maintenance window —
this restarts running containers unless live-restore is already enabled."
        if [[ -r "$DJ" ]]; then
            grep -q '"no-new-privileges": true' "$DJ" \
                && ok "daemon.json: no-new-privileges enabled" \
                || warn "daemon.json: no-new-privileges not set" \
"Container processes can gain privileges via setuid binaries. Add
\"no-new-privileges\": true to $DJ (validate the JSON with
'sudo docker info' or 'python3 -m json.tool $DJ').
$DOCKER_RESTART"
            grep -q '"live-restore": true' "$DJ" \
                && ok "daemon.json: live-restore enabled" \
                || warn "daemon.json: live-restore not set" \
"Without live-restore, a dockerd restart (including from an unattended upgrade)
takes every container down with it. Add \"live-restore\": true to $DJ.
$DOCKER_RESTART"
            grep -q '"icc": false' "$DJ" \
                && ok "daemon.json: inter-container comms restricted (icc=false)" \
                || warn "daemon.json: icc not restricted" \
"With icc=true every container on the default bridge can talk to every other,
so one compromised container can reach the rest. Add \"icc\": false to $DJ and
put containers that must talk to each other on an explicit user-defined
network. Test first — this breaks legacy setups that rely on the default bridge.
$DOCKER_RESTART"
        else
            warn "no /etc/docker/daemon.json (daemon hardening not applied)" \
"Create it with the baseline this suite applies, then restart the daemon:
{ \"no-new-privileges\": true, \"live-restore\": true, \"icc\": false,
  \"userland-proxy\": false, \"log-driver\": \"json-file\",
  \"log-opts\": { \"max-size\": \"10m\", \"max-file\": \"3\" } }
$DOCKER_RESTART"
        fi
        if [[ -n "$ADMIN_USER" ]]; then
            grep -qw docker <<<"$(id -nG "$ADMIN_USER" 2>/dev/null)" \
                && ok "$ADMIN_USER is in the docker group" \
                || warn "$ADMIN_USER is not in the docker group" \
"Informational: without it, $ADMIN_USER must prefix every docker command with
sudo. Note that docker group membership IS root-equivalent (it can mount the
host filesystem into a container), so leaving it out is the safer choice.
Only if you want it:
\$ sudo usermod -aG docker $ADMIN_USER"
        fi
        EXPOSED=$(docker ps --format '{{.Names}}: {{.Ports}}' 2>/dev/null | grep -E '0\.0\.0\.0|\[::\]' || true)
        if [[ -n "$EXPOSED" ]]; then
            warn "containers publishing on all interfaces (bypasses UFW):
$(echo "$EXPOSED" | sed 's/^/           /')" \
"Docker inserts its rules into the DOCKER-USER/nat chains ahead of UFW, so
these ports are reachable from the internet even though 'ufw status' shows
default deny. Two fixes:
1. Bind to localhost in the compose/run definition and reverse-proxy it:
   ports: ['127.0.0.1:8080:8080']   (instead of '8080:8080')
2. Or add explicit rules to the DOCKER-USER chain — e.g.
   sudo iptables -I DOCKER-USER -i <wan-if> ! -s <trusted-cidr> -j DROP
Verify from OUTSIDE the host: nmap -Pn -p <port> <public-ip>"
        else
            ok "no containers publishing ports on all interfaces"
        fi
        [[ -x /opt/docker-bench-security/docker-bench-security.sh ]] \
            && info "re-run CIS benchmark: cd /opt/docker-bench-security && sudo sh docker-bench-security.sh"
    else
        bad "docker is installed but the service is NOT active" \
"\$ sudo systemctl status docker --no-pager -l
\$ sudo journalctl -u docker -n 50 --no-pager
A common cause is invalid JSON in /etc/docker/daemon.json:
\$ python3 -m json.tool /etc/docker/daemon.json >/dev/null && echo 'JSON OK'
\$ sudo systemctl enable --now docker"
    fi
fi

# --------------------------------------------------------- pending updates ---
hdr "Patch status"
PENDING=$(apt-get -s dist-upgrade 2>/dev/null | grep -c '^Inst' || true)
SECURITY=$(apt-get -s dist-upgrade 2>/dev/null | grep '^Inst' | grep -ci 'securi' || true)
if (( SECURITY > 0 )); then
    warn "$SECURITY pending SECURITY update(s) ($PENDING total) — unattended-upgrades should apply them within 24h" \
"See exactly what is pending:
apt-get -s dist-upgrade | grep ^Inst | grep -i securi
If they are still pending after 24h, unattended-upgrades is failing or the
origin is not in its allowlist:
\$ sudo unattended-upgrade --dry-run --debug 2>&1 | tail -30
\$ sudo tail -50 /var/log/unattended-upgrades/unattended-upgrades.log
To apply now (schedule it — services will restart):
\$ sudo apt-get update && sudo apt-get -y dist-upgrade"
elif (( PENDING > 0 )); then
    ok "no pending security updates ($PENDING non-security updates pending)"
else
    ok "system fully up to date"
fi
if [[ -f /var/run/reboot-required ]]; then
    RR_PKGS=$(paste -sd', ' - < /var/run/reboot-required.pkgs 2>/dev/null)
    PVE_REBOOT_NOTE=""
    (( IS_PVE )) && PVE_REBOOT_NOTE="
On a Proxmox VE host: migrate or shut down guests first, and confirm the new
kernel is the one that will boot ('proxmox-boot-tool kernel list'). Pin the
current kernel if you want a controlled rollback path:
'proxmox-boot-tool kernel pin <version>'."
    warn "REBOOT REQUIRED: ${RR_PKGS:-see /var/run/reboot-required.pkgs}" \
"A patched kernel on disk is not a patched kernel in memory — the running kernel
keeps the old vulnerabilities until you boot into the new one. Check what is
running vs installed:
uname -r ; dpkg -l | grep -E 'linux-image|proxmox-kernel' | grep ^ii
Then reboot in a maintenance window:
sudo shutdown -r +5 'kernel security update'$PVE_REBOOT_NOTE
If reboots are hard to schedule, consider livepatching for the interim."
else
    ok "no reboot required"
fi

# ------------------------------------------------------------------ Lynis ----
hdr "Lynis"
LYNIS_REPORT=/var/log/lynis-report.dat
LYNIS_LOG=/var/log/lynis.log

# Known remediation for the Lynis tests that fire most often on a Debian/Ubuntu/
# Proxmox host. Anything not listed falls back to 'lynis show details <ID>'.
lynis_hint() {
    case "$1" in
    ACCT-9622|ACCT-9626|ACCT-9628|ACCT-9630)
        echo "Enable process/system accounting:
\$ sudo apt-get install -y acct sysstat
\$ sudo sed -ri 's/^ENABLED=.*/ENABLED=\"true\"/' /etc/default/sysstat
\$ sudo systemctl enable --now sysstat acct" ;;
    AUTH-9229|AUTH-9230)
        echo "Password hashing method/rounds in /etc/login.defs are not explicitly set
(ENCRYPT_METHOD SHA512 or yescrypt, SHA_CRYPT_MIN_ROUNDS 65536). This only
affects passwords set from now on. Cosmetic on a key-only host with the root
password locked — accept it unless you have interactive password accounts." ;;
    AUTH-9262)
        echo "No password strength enforcement. Only matters if any account can set its
own password:
\$ sudo apt-get install -y libpam-pwquality" ;;
    AUTH-9282|AUTH-9286)
        echo "Password aging is unset for existing accounts (login.defs only affects NEW
accounts). For each human account:
\$ sudo chage -M 365 -m 1 -W 14 ${ADMIN_USER:-<user>}
\$ sudo chage -l ${ADMIN_USER:-<user>}
Irrelevant for accounts with locked passwords and key-only SSH." ;;
    AUTH-9328)
        echo "Default umask is looser than 027:
\$ sudo sed -ri 's/^UMASK.*/UMASK           027/' /etc/login.defs" ;;
    BANN-7126|BANN-7130)
        echo "No legal banner in /etc/issue and /etc/issue.net. Some jurisdictions/
auditors require one before prosecution is possible:
\$ printf 'Authorized access only. All activity is logged and monitored.\n' | sudo tee /etc/issue /etc/issue.net" ;;
    BOOT-5122)
        echo "GRUB has no password, so anyone at the console (or the Proxmox/iDRAC virtual
console) can edit the kernel cmdline and boot to a root shell. Physical/console
access control is often the better mitigation. To set one:
'sudo grub-mkpasswd-pbkdf2', then add set superusers/password_pbkdf2 in
/etc/grub.d/40_custom and run 'sudo update-grub'." ;;
    BOOT-5180|BOOT-5264)
        echo "Informational: Lynis is listing what starts at boot / the console-getty
policy. Review what is enabled and disable anything you do not recognise:
\$ systemctl list-unit-files --state=enabled --type=service
Safe to accept once you have read the list." ;;
    CRYP-7902)
        echo "An installed certificate is expired or near expiry:
\$ sudo lynis show details CRYP-7902
Renew it (certbot renew / your CA) — expiry breaks clients before it breaks security." ;;
    DEB-0280|DEB-0810|DEB-0811)
        echo "Optional apt helpers (apt-listbugs / apt-listchanges / debsums) are missing.
They add change visibility, not hardening — safe to accept, or:
\$ sudo apt-get install -y apt-listchanges debsums" ;;
    FILE-6310)
        echo "/home, /tmp, /var are not separate filesystems, so one runaway log or upload
can fill / and take the host down. Cannot be fixed without repartitioning —
accept it, or mitigate: 'sudo systemctl enable --now tmp.mount' for a tmpfs
/tmp, plus disk-usage alerting." ;;
    FILE-7524)
        echo "Files under /etc have permissions Lynis considers too open (often
world-readable configs, or a stray world-writable file). See exactly which:
\$ sudo lynis show details FILE-7524
Then tighten only those files. Find world-writable ones yourself:
\$ sudo find /etc -xdev -type f -perm -0002 -printf '%M %p\n'" ;;
    FINT-4350)
        echo "No file integrity monitoring. auditd covers privileged activity; AIDE adds
'what changed on disk':
\$ sudo apt-get install -y aide aide-common
\$ sudo aideinit          # slow; run once, then check with 'aide --check'" ;;
    FIRE-4513)
        echo "Lynis could not confirm the firewall is logging or the ruleset is non-empty.
Cross-check the UFW section above; on Proxmox also check 'pve-firewall status'." ;;
    HRDN-7222)
        echo "Compilers (gcc/cc) are world-executable, which helps local exploitation:
\$ sudo dpkg-statoverride --update --add root root 0750 /usr/bin/gcc
Skip this on a host that builds software (DKMS/ZFS modules need gcc)." ;;
    HRDN-7230)
        echo "No malware scanner installed. Low value on a server with no user uploads:
\$ sudo apt-get install -y rkhunter    # or clamav for file scanning" ;;
    HTTP-6622|HTTP-6641)
        echo "A web server was detected — harden it separately (TLS config, headers,
version disclosure). Out of scope for this audit." ;;
    KRNL-5677|KRNL-5788)
        echo "The running kernel differs from the newest installed one, or Lynis cannot map
the image — this is the same finding as 'REBOOT REQUIRED' above. Reboot." ;;
    KRNL-6000)
        echo "One or more sysctl values differ from Lynis's opinionated profile. See which
keys and what it wants:
\$ sudo lynis show details KRNL-6000
Cross-check against /etc/sysctl.d/99-hardening.conf before changing anything —
this audit's own sysctl section covers the values that matter most, and some of
Lynis's asks (e.g. disabling IPv6 autoconf, net.ipv4.ip_forward=0) will break a
router, VPN endpoint, or Docker host. Apply selectively." ;;
    KRNL-5820)
        echo "Core dumps are not disabled for all users:
\$ printf '* hard core 0\n* soft core 0\n' | sudo tee /etc/security/limits.d/99-core.conf
(fs.suid_dumpable=0 is already checked separately above.)" ;;
    KRNL-5830)
        echo "Reboot needed to activate the updated kernel — see the Patch status section." ;;
    LOGG-2154)
        echo "klogd/syslog forwarding not detected. journald is in use on systemd hosts —
usually safe to accept. Consider shipping logs off-host (rsyslog -> central
collector) so an attacker cannot erase them." ;;
    LOGG-2190)
        echo "Deleted files are still held open by running processes — normal after a
package upgrade or log rotation, but it also means those processes are running
old code (including old library versions with the CVEs you just patched):
\$ sudo lsof +L1 2>/dev/null | awk '{print \$1, \$2, \$NF}' | sort -u | head -20
Restart the services listed, or use 'sudo needrestart' to be told which." ;;
    MAIL-8818)
        echo "Postfix banner leaks the MTA version:
\$ sudo postconf -e 'smtpd_banner=\$myhostname ESMTP'
\$ sudo systemctl reload postfix" ;;
    NAME-4028|NAME-4404)
        echo "DNS/hostname hygiene (no domain name set, or /etc/hosts lacks the FQDN).
Cosmetic unless mail or TLS depends on the FQDN:
\$ hostnamectl status" ;;
    NETW-3200)
        echo "Unused network protocols are loadable (dccp, sctp, rds, tipc) — extra kernel
attack surface:
\$ printf 'install dccp /bin/true\ninstall sctp /bin/true\ninstall rds /bin/true\ninstall tipc /bin/true\n' | sudo tee /etc/modprobe.d/99-disable-protocols.conf
Takes effect for modules not already loaded ('lsmod | grep -E \"dccp|sctp|rds|tipc\"')." ;;
    PKGS-7346|PKGS-7392|PKGS-7398)
        echo "Packages with known vulnerabilities, or orphaned/unneeded packages. See which:
\$ sudo lynis show details ${1}
\$ sudo apt-get update && apt list --upgradable
Patch them (schedule it — services restart):
  sudo apt-get -y dist-upgrade
  sudo apt-get autoremove --purge" ;;
    PKGS-7388)
        echo "Lynis could not find a security repository. Verify before believing it — this
is a known false positive on hosts using the deb822 format
(/etc/apt/sources.list.d/*.sources), which older Lynis versions do not parse:
\$ grep -rniE 'security' /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null
\$ apt-get -s dist-upgrade | grep -i security
If a *-security suite is listed and this audit's 'Patch status' section reports
pending security updates correctly, the repo is configured and this warning can
be accepted. If nothing matches, add the security suite for your release —
without it you receive NO security patches at all." ;;
    PKGS-7370)
        echo "debsums is not installed, so package file integrity cannot be verified:
\$ sudo apt-get install -y debsums
\$ sudo debsums -s     # lists files that differ from the package" ;;
    PKGS-7394)
        echo "apt-show-versions missing (used to detect held-back/mixed-origin packages):
\$ sudo apt-get install -y apt-show-versions" ;;
    SCHD-7704)
        echo "The 'at' scheduler is available. If unused, remove it — it is a common
persistence mechanism:
\$ sudo apt-get purge -y at" ;;
    SSH-7408)
        echo "Lynis wants stricter sshd values than the defaults. Check which one it flagged
with 'sudo lynis show details SSH-7408' — typical asks are MaxAuthTries 3,
MaxSessions 2, LoginGraceTime 60, ClientAliveCountMax 2, TCPKeepAlive no,
AllowAgentForwarding no, AllowTcpForwarding no, Compression no.
Add the ones you want to /etc/ssh/sshd_config.d/99-hardening.conf, then
'sudo sshd -t && sudo systemctl restart ssh'. Note AllowTcpForwarding no breaks
SSH tunnels/port-forwards and remote VS Code; MaxSessions 2 breaks multiplexed
sessions. Decide per host — a lower Lynis score here can be the right call." ;;
    STRG-1840|STRG-1846)
        echo "USB storage / FireWire drivers are loadable — a data-exfiltration path on a
host with physical access:
\$ printf 'install usb-storage /bin/true\ninstall firewire-core /bin/true\n' | sudo tee /etc/modprobe.d/99-disable-storage.conf
Do NOT do this if you ever attach USB disks (backups, USB passthrough to VMs)." ;;
    TIME-3104)
        echo "Lynis wants 2+ NTP sources. chrony's pool directive already supplies several —
verify with 'chronyc sources -v' and accept if healthy." ;;
    TOOL-5002)
        echo "No configuration-management tool (Ansible/Salt/Puppet) detected. Not a
vulnerability; it is Lynis nudging you toward reproducible config. This
hardening repo plus 'git' is a reasonable answer." ;;
    USB-1000|USB-3000)
        echo "See STRG-1840 — disable usb-storage via modprobe if the host has untrusted
physical access and no USB disks." ;;
    *)  echo "\$ sudo lynis show details $1" ;;
    esac
}

if command -v lynis >/dev/null; then
    if [[ $RUN_LYNIS -eq 1 ]]; then
        echo "  running fresh Lynis audit (a few minutes)..."
        lynis audit system --quick --no-colors >/dev/null 2>&1 || true
    fi
    if [[ -r "$LYNIS_REPORT" ]]; then
        IDX=$(sed -n 's/^hardening_index=\([0-9][0-9]*\).*/\1/p' "$LYNIS_REPORT" | head -1)
        IDX="${IDX:-?}"
        WARNS=$(grep -c '^warning\[\]' "$LYNIS_REPORT" || echo 0)
        SUGG=$(grep -c '^suggestion\[\]' "$LYNIS_REPORT" || echo 0)
        AGE_DAYS=$(( ( $(date +%s) - $(stat -c %Y "$LYNIS_REPORT") ) / 86400 ))
        if (( WARNS > 0 )); then
            warn "Lynis hardening index ${IDX}/100 with $WARNS warning(s), $SUGG suggestions (report ${AGE_DAYS}d old)" \
"Each item is listed below with a remediation. The hardening index is a ratio of
tests passed to tests attempted, not a grade — a host that legitimately declines
suggestions (USB storage enabled for backups, SSH forwarding kept for tunnels)
will sit in the 70s and that can be correct. Fix warnings first; treat
suggestions as a menu.
Raw sources on this host:
  $LYNIS_REPORT   machine-readable results (warning[]= / suggestion[]= lines)
  $LYNIS_LOG      full transcript of every test, with the reasoning
Useful commands:
  sudo lynis show details <TEST-ID>    what the test checks and why
  sudo lynis audit system              full (non-quick) interactive run
  grep '^suggestion\[\]' $LYNIS_REPORT | cut -d'|' -f1-2"
        else
            ok "Lynis hardening index ${IDX}/100, no warnings, $SUGG suggestions (report ${AGE_DAYS}d old)"
        fi

        # ---- itemise the report so the numbers above are actionable ----------
        lynis_items() {  # lynis_items <warning|suggestion>
            grep "^$1\[\]=" "$LYNIS_REPORT" 2>/dev/null | sed "s/^$1\[\]=//"
        }
        show_items() {  # show_items <warning|suggestion> <marker> <record?>
            local kind="$1" marker="$2" do_record="$3" line id text rest
            while IFS= read -r line; do
                [[ -z "$line" ]] && continue
                id="${line%%|*}"; rest="${line#*|}"; text="${rest%%|*}"
                [[ -z "$text" || "$text" == "-" ]] && text="(no description — see lynis show details)"
                printf '    %s %-12s %s\n' "$marker" "$id" "$text"
                if [[ "$do_record" == "record" ]]; then
                    record "LYNIS-${kind^^}" "$id — $text" "$(lynis_hint "$id")" manual
                fi
            done < <(lynis_items "$kind")
        }

        if (( WARNS > 0 )); then
            echo "  Lynis warnings ($WARNS) — remediation for each is in the section below:"
            show_items warning "!" record
        fi
        if (( SUGG > 0 )); then
            if (( LYNIS_DETAILS )); then
                echo "  Lynis suggestions ($SUGG) — remediation for each is in the section below:"
                show_items suggestion "-" record
            else
                echo "  Lynis suggestions ($SUGG) — IDs only, (n) = number of separate items for"
                echo "  that test; re-run with --lynis-details for the full text plus a fix:"
                lynis_items suggestion | cut -d'|' -f1 \
                    | awk '{ c[$0]++; if (!seen[$0]++) order[++n]=$0 }
                           END { for (i=1;i<=n;i++)
                                     printf "%s%s ", order[i],
                                            (c[order[i]]>1 ? "("c[order[i]]")" : "") }' \
                    | fold -s -w 66 | sed 's/^/      /'
            fi
        fi

        (( AGE_DAYS > 30 )) && [[ $RUN_LYNIS -eq 0 ]] \
            && info "report is ${AGE_DAYS}d old — re-run with --lynis for a fresh scan"
    else
        warn "no Lynis report found — run with --lynis" \
"Re-run this audit with --lynis (a scan takes a few minutes), or run it directly:
  sudo lynis audit system --quick
Results land in $LYNIS_REPORT (parseable) and $LYNIS_LOG (full
transcript), and this audit will itemise them with fixes on the next run."
    fi
else
    warn "lynis is not installed" \
"Lynis is a broad CIS-style auditor — it finds the long tail this script does not
check for. Installing is out of scope for the auditor:
  sudo apt-get install -y lynis
  sudo lynis audit system --quick
On Debian the packaged version lags upstream; for the current release use the
CISOfy apt repo (https://packages.cisofy.com/community)."
fi

# ------------------------------------------------------------ remediation ----
# Findings are stored as "sev<US>msg<US>class<US>remedy"; split without a
# subshell so multi-line remedies survive intact.
split_finding() {  # sets F_SEV F_MSG F_CLASS F_FIX
    local rec="$1"
    F_SEV="${rec%%"$US"*}";   rec="${rec#*"$US"}"
    F_MSG="${rec%%"$US"*}";   rec="${rec#*"$US"}"
    F_CLASS="${rec%%"$US"*}"; F_FIX="${rec#*"$US"}"
}

# Backstop for the "the auditor never installs software" rule: even if a check is
# misclassified as auto, a command that would add packages is refused. Deploying
# tooling is harden-server.sh's job — the audit only fixes misconfiguration of
# what is already on the box.
is_install_cmd() {
    [[ "$1" =~ (apt|apt-get|aptitude|dpkg|yum|dnf|zypper|pacman|apk|snap|pip3?|npm|cargo|gem|go)[[:space:]]+(-[^[:space:]]+[[:space:]]+)*(install|add|-i|--install) ]] \
        || [[ "$1" =~ (curl|wget)[[:space:]].*\|[[:space:]]*(sudo[[:space:]]+)?(ba)?sh ]]
}

if (( ${#FINDINGS[@]} > 0 )); then
    echo ""
    echo "=============================================================="
    echo " Remediation guidance"
    echo "=============================================================="
    echo " [auto]   = idempotent, cannot cost you remote access — '--remediate' applies these"
    echo " [manual] = apply by hand: touches SSH/firewall/keys/kernel, installs"
    echo "            software, or needs a judgement call"
    echo " Lines beginning with '\$' are the commands; everything else is context."
    echo " --remediate never installs packages — that is harden-server.sh's job."
    N=0
    for rec in "${FINDINGS[@]}"; do
        split_finding "$rec"
        N=$((N+1))
        printf '\n%2d. [%s] %s\n' "$N" "$F_SEV" "$F_MSG"
        if [[ "$F_CLASS" == "none" ]]; then
            printf '    (no remediation recorded — investigate manually)\n'
            continue
        fi
        printf '    fix: [%s]\n' "$F_CLASS"
        while IFS= read -r line; do
            [[ "$line" == '$ '* ]] \
                && printf '      %s\n' "$line" \
                || printf '    %s\n' "$line"
        done <<< "$F_FIX"
    done
fi

# --------------------------------------------------------- apply the fixes ---
if (( REMEDIATE )); then
    echo ""
    echo "=============================================================="
    if (( DRY_RUN )); then
        echo " Remediation — DRY RUN: $AUTO_FIXABLE [auto] finding(s), nothing will be executed"
    else
        echo " Remediation — APPLYING $AUTO_FIXABLE [auto] finding(s)"
    fi
    echo " $MANUAL_ONLY finding(s) classified [manual] are NOT touched"
    echo " package installs are refused here — use harden-server.sh for those"
    echo "=============================================================="
    if (( AUTO_FIXABLE == 0 )); then
        echo " nothing to apply"
    else
        if (( ! DRY_RUN )) && [[ -t 0 ]]; then
            echo " starting in 5s — Ctrl-C to abort"
            sleep 5
        fi
        for rec in "${FINDINGS[@]}"; do
            split_finding "$rec"
            [[ "$F_CLASS" == "auto" ]] || continue

            # Refuse the whole finding if any of its commands would install
            # software — never half-apply, and never turn the auditor into an
            # installer.
            HAS_INSTALL=0
            while IFS= read -r line; do
                [[ "$line" == '$ '* ]] || continue
                is_install_cmd "${line#\$ }" && HAS_INSTALL=1
            done <<< "$F_FIX"
            if (( HAS_INSTALL )); then
                printf '\n~~ SKIPPED (would install software — use harden-server.sh): %s\n' "$F_MSG"
                FIX_SKIPPED=$((FIX_SKIPPED+1))
                continue
            fi

            printf '\n>> %s\n' "$F_MSG"
            FINDING_OK=1
            while IFS= read -r line; do
                [[ "$line" == '$ '* ]] || continue
                CMD="${line#\$ }"
                if (( DRY_RUN )); then
                    printf '   would run: %s\n' "$CMD"
                    continue
                fi
                printf '   + %s\n' "$CMD"
                if OUT=$(bash -c "$CMD" 2>&1); then
                    [[ -n "$OUT" ]] && printf '%s\n' "$OUT" | sed 's/^/       /'
                else
                    RC=$?
                    FINDING_OK=0
                    printf '     !! exit %d\n' "$RC"
                    [[ -n "$OUT" ]] && printf '%s\n' "$OUT" | sed 's/^/       /'
                fi
            done <<< "$F_FIX"
            if (( ! DRY_RUN )); then
                (( FINDING_OK )) && FIXED=$((FIXED+1)) || FIX_FAILED=$((FIX_FAILED+1))
            fi
        done
        if (( ! DRY_RUN )); then
            printf '\n applied: %d finding(s), %d had a failing command, %d skipped\n' \
                "$FIXED" "$FIX_FAILED" "$FIX_SKIPPED"
            echo " re-run the audit WITHOUT --remediate to confirm the new state"
        fi
    fi
fi

# ------------------------------------------------------- fix-script export ---
if [[ -n "$FIX_SCRIPT" ]]; then
    {
        cat <<'PREAMBLE'
#!/usr/bin/env bash
# Remediation commands proposed by audit-server.sh — NOT yet executed.
#
# Findings classified [auto] are live commands. Findings classified [manual] are
# commented out: they touch SSH, firewall defaults, key material, the kernel
# cmdline, or package upgrades, and applying them blindly can cost you remote
# access. Read each block, uncomment what you want, delete the rest.
set -euo pipefail

if [[ "${1:-}" != "--i-have-reviewed-this" ]]; then
    echo "Review this script first, then run:  bash $0 --i-have-reviewed-this"
    exit 1
fi
PREAMBLE
        printf '\n# generated %s on %s\n' "$(date '+%F %T')" "$(hostname)"
        for rec in "${FINDINGS[@]}"; do
            split_finding "$rec"
            [[ "$F_CLASS" == "none" ]] && continue
            grep -q '^\$ ' <<< "$F_FIX" || continue
            printf '\n# --- [%s] %s\n' "$F_SEV" "$F_MSG"
            [[ "$F_CLASS" == "manual" ]] && printf '# --- MANUAL: review before uncommenting\n'
            while IFS= read -r line; do
                [[ "$line" == '$ '* ]] || continue
                if [[ "$F_CLASS" == "manual" ]] || is_install_cmd "${line#\$ }"; then
                    printf '# %s\n' "${line#\$ }"
                else
                    printf '%s\n' "${line#\$ }"
                fi
            done <<< "$F_FIX"
        done
    } > "$FIX_SCRIPT"
    chmod 700 "$FIX_SCRIPT"
    echo ""
    echo " Remediation commands written to $FIX_SCRIPT (mode 700, nothing executed)"
fi

# ---------------------------------------------------------------- summary ----
echo ""
echo "=============================================================="
printf ' Audit complete: %d passed, %d warnings, %d FAILED\n' "$PASS" "$WARN" "$FAIL"
if (( ${#FINDINGS[@]} > 0 )); then
    printf ' Remediation: %d fixable automatically, %d need a human decision\n' \
        "$AUTO_FIXABLE" "$MANUAL_ONLY"
    (( REMEDIATE )) || echo " Apply the safe ones with: sudo $0 ${ORIG_ARGS[*]:-} --remediate   (add --dry-run to preview)"
fi
echo " Transcript appended to $LOG_FILE"
echo "=============================================================="
(( FAIL == 0 ))
