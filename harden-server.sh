#!/usr/bin/env bash
#
# harden-server.sh — baseline setup + hardening for a newly provisioned
# Debian/Ubuntu server (VM or bare metal; for Proxmox LXCs use harden-lxc.sh).
#
# Idempotent: safe to re-run at any time — it converges the system to the
# desired state. Supports Debian 11/12 and Ubuntu 20.04-24.04.
#
# Usage (as root):
#   ./harden-server.sh --user deploy --pubkey-file ./id_ed25519.pub [options]
#   ./harden-server.sh --user deploy --pubkey "ssh-ed25519 AAAA..." --swap 2G --crowdsec --docker
#
# Options:
#   --user <name>         non-root sudo user to create (required)
#   --pubkey <key>        OpenSSH public key for that user (or --pubkey-file)
#   --pubkey-file <path>  file containing the public key
#   --ssh-port <port>     SSH port (default 2222)
#   --allow-port <spec>   extra UFW allow rule, repeatable (e.g. 443/tcp)
#   --swap <mode>         swap file: 'auto' (default — create 2G only if RAM < 2GB
#                         and no swap exists), 'off', or an explicit size (2G, 512M)
#   --mac <mode>          mandatory access control: 'apparmor' (default), 'selinux'
#                         (requires reboot + relabel; not recommended on Ubuntu), 'off'
#   --crowdsec            install CrowdSec + firewall bouncer (iptables/nftables
#                         remediation — works alongside UFW)
#   --docker              install Docker CE from the official repo, add the new user
#                         to the docker group, apply daemon.json hardening, and run
#                         docker-bench-security
#   --skip-lynis          skip the Lynis security audit at the end
#
# What it does:
#    1. apt update / full-upgrade / autoremove
#    2. Installs essential + security tooling (fail2ban, ufw, auditd,
#       unattended-upgrades, chrony, lynis, etc.)
#    3. Creates a non-root sudo user with the supplied SSH public key
#    4. SSH: custom port, root login disabled, public-key auth ONLY,
#       access restricted to the new user
#    5. UFW: default deny incoming / allow outgoing + allow-listed ports
#    6. fail2ban jail for sshd
#    7. (optional) CrowdSec + firewall bouncer for crowd-sourced IP remediation
#    8. Automatic security updates via unattended-upgrades
#    9. NTP time synchronization via chrony (replaces systemd-timesyncd)
#   10. Optional swap file for low-RAM systems (tuned swappiness/vfs_cache_pressure)
#   11. Mandatory access control: AppArmor enforced (or SELinux on request)
#   12. auditd with a strong baseline ruleset
#   13. sysctl network/kernel hardening, secure shared memory, login.defs
#   14. Tightens permissions on sensitive files (/etc/shadow, sshd_config,
#       sudoers, grub.cfg, ...)
#   15. (optional) Docker CE install + basic daemon hardening + docker-bench-security
#   16. Lynis security audit with hardening-index report
#
# Everything the script does (stdout + stderr of every command) is logged to
# /var/log/harden-server.log.
#
# IMPORTANT: keep your current SSH session open and verify you can log in
# as the new user on the new SSH port BEFORE disconnecting.

set -euo pipefail

# ------------------------------------------------------------------ config ---
SSH_PORT=2222
NEW_USER=""
PUBKEY=""
EXTRA_PORTS=()          # e.g. 80/tcp 443/tcp — added to UFW allow list
SWAP_MODE="auto"        # auto | off | explicit size (2G, 512M, ...)
MAC_MODE="apparmor"     # apparmor | selinux | off
INSTALL_CROWDSEC=0
INSTALL_DOCKER=0
RUN_LYNIS=1
LOG_FILE="/var/log/harden-server.log"

# ------------------------------------------------------------------ helpers --
log()  { echo -e "[$(date '+%F %T')] $*"; }
die()  { echo "ERROR: $*" >&2; exit 1; }

STEP=0
section() { STEP=$((STEP + 1)); log ""; log "===== [$STEP] $* ====="; }

usage() {
    grep '^#' "$0" | sed 's/^# \{0,1\}//' | head -60
    exit 1
}

# ------------------------------------------------------------------ args -----
while [[ $# -gt 0 ]]; do
    case "$1" in
        --user)        NEW_USER="$2"; shift 2 ;;
        --pubkey)      PUBKEY="$2"; shift 2 ;;
        --pubkey-file) [[ -r "$2" ]] || die "cannot read pubkey file: $2"
                       PUBKEY="$(cat "$2")"; shift 2 ;;
        --allow-port)  EXTRA_PORTS+=("$2"); shift 2 ;;
        --ssh-port)    SSH_PORT="$2"; shift 2 ;;
        --swap)        SWAP_MODE="$2"; shift 2 ;;
        --mac)         MAC_MODE="$2"; shift 2 ;;
        --crowdsec)    INSTALL_CROWDSEC=1; shift ;;
        --docker)      INSTALL_DOCKER=1; shift ;;
        --skip-lynis)  RUN_LYNIS=0; shift ;;
        -h|--help)     usage ;;
        *)             die "unknown argument: $1 (see --help)" ;;
    esac
done

[[ $EUID -eq 0 ]]  || die "must run as root (sudo)"
[[ -n "$NEW_USER" ]] || die "--user is required"
[[ -n "$PUBKEY" ]]   || die "--pubkey or --pubkey-file is required (prevents SSH lockout)"
[[ "$NEW_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "invalid username: $NEW_USER"
echo "$PUBKEY" | grep -qE '^(ssh-(rsa|ed25519)|ecdsa-sha2) ' \
    || die "supplied key does not look like an OpenSSH public key"
[[ "$SWAP_MODE" =~ ^(auto|off|[0-9]+[MG])$ ]] \
    || die "invalid --swap value: $SWAP_MODE (use auto, off, or a size like 2G / 512M)"
[[ "$MAC_MODE" =~ ^(apparmor|selinux|off)$ ]] \
    || die "invalid --mac value: $MAC_MODE (use apparmor, selinux, or off)"
command -v apt-get >/dev/null || die "this script targets Debian/Ubuntu (apt)"
. /etc/os-release
[[ "${ID:-}" =~ ^(debian|ubuntu)$ || "${ID_LIKE:-}" =~ debian ]] \
    || die "unsupported distro: ${ID:-unknown} (Debian/Ubuntu only)"

export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a       # never prompt to restart services during upgrades

# ------------------------------------------------- full-session audit log ----
# Every command's stdout AND stderr from here on is captured to $LOG_FILE.
touch "$LOG_FILE" && chmod 600 "$LOG_FILE"
exec > >(tee -a "$LOG_FILE") 2>&1
log "harden-server.sh starting — args: user=$NEW_USER ssh_port=$SSH_PORT swap=$SWAP_MODE mac=$MAC_MODE crowdsec=$INSTALL_CROWDSEC docker=$INSTALL_DOCKER lynis=$RUN_LYNIS extra_ports=${EXTRA_PORTS[*]:-none}"
log "full transcript: $LOG_FILE"

# --------------------------------------------------------- update / upgrade --
section "Updating system packages"
apt-get update -y
apt-get -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" \
        full-upgrade -y
apt-get autoremove --purge -y
apt-get autoclean -y

# --------------------------------------------------------- essential tooling -
section "Installing essential packages"
apt-get install -y \
    fail2ban \
    ufw \
    auditd audispd-plugins \
    unattended-upgrades apt-listchanges \
    chrony \
    lynis \
    openssh-server \
    sudo \
    curl wget git gnupg ca-certificates \
    vim htop tmux \
    net-tools \
    needrestart \
    libpam-pwquality \
    rsyslog

# --------------------------------------------------------- non-root sudo user
section "Creating sudo user '$NEW_USER'"
if id "$NEW_USER" &>/dev/null; then
    log "user $NEW_USER already exists — skipping creation"
else
    adduser --disabled-password --gecos "" "$NEW_USER"
fi
usermod -aG sudo "$NEW_USER"

# The account has no password (key-only login), so sudo must not prompt for one.
# Same convention as cloud images (ubuntu/admin users).
echo "$NEW_USER ALL=(ALL:ALL) NOPASSWD:ALL" > "/etc/sudoers.d/90-$NEW_USER"
chmod 440 "/etc/sudoers.d/90-$NEW_USER"
visudo -cf "/etc/sudoers.d/90-$NEW_USER" >/dev/null \
    || die "sudoers drop-in failed validation"

USER_HOME=$(getent passwd "$NEW_USER" | cut -d: -f6)
install -d -m 700 -o "$NEW_USER" -g "$NEW_USER" "$USER_HOME/.ssh"
AUTH_KEYS="$USER_HOME/.ssh/authorized_keys"
touch "$AUTH_KEYS"
grep -qxF "$PUBKEY" "$AUTH_KEYS" || echo "$PUBKEY" >> "$AUTH_KEYS"
chmod 600 "$AUTH_KEYS"
chown "$NEW_USER:$NEW_USER" "$AUTH_KEYS"
chmod 750 "$USER_HOME"

# --------------------------------------------------------- sshd hardening ----
section "Hardening sshd (port $SSH_PORT, key-only, no root)"
install -d -m 755 /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-hardening.conf <<EOF
# Managed by harden-server.sh
Port $SSH_PORT
Protocol 2

PermitRootLogin no
AllowUsers $NEW_USER

# Public-key auth only
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitEmptyPasswords no
AuthenticationMethods publickey

# Session / brute-force limits
MaxAuthTries 3
MaxSessions 4
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2

# Reduce attack surface
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
PermitTunnel no
UseDNS no
Banner none
EOF

# Some cloud images ship a drop-in that force-enables password auth — remove it.
rm -f /etc/ssh/sshd_config.d/50-cloud-init.conf

sshd -t || die "sshd config validation failed — NOT restarting sshd"
systemctl restart ssh 2>/dev/null || systemctl restart sshd

# --------------------------------------------------------- UFW firewall ------
section "Configuring UFW (default deny incoming)"
ufw --force reset >/dev/null
ufw default deny incoming
ufw default allow outgoing
ufw limit "${SSH_PORT}/tcp" comment 'SSH (rate-limited)'
for p in "${EXTRA_PORTS[@]:-}"; do
    [[ -n "$p" ]] && ufw allow "$p"
done
ufw logging on
ufw --force enable
ufw status verbose

# --------------------------------------------------------- fail2ban ----------
section "Configuring fail2ban"
cat > /etc/fail2ban/jail.local <<EOF
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5
backend  = systemd

[sshd]
enabled  = true
port     = $SSH_PORT
maxretry = 3
bantime  = 24h
EOF
systemctl enable --now fail2ban
systemctl restart fail2ban

# --------------------------------------------------------- CrowdSec (opt) ----
if [[ $INSTALL_CROWDSEC -eq 1 ]]; then
    section "Installing CrowdSec + firewall bouncer"
    # Add the official CrowdSec apt repository (skipped if already present)
    if ! ls /etc/apt/sources.list.d/crowdsec* &>/dev/null; then
        curl -s https://install.crowdsec.net | sh
    fi
    apt-get install -y crowdsec crowdsec-firewall-bouncer-iptables
    # Baseline collections (sshd/linux are normally auto-installed; be explicit)
    cscli collections install crowdsecurity/sshd crowdsecurity/linux 2>/dev/null || true
    systemctl enable --now crowdsec
    systemctl enable --now crowdsec-firewall-bouncer
    systemctl restart crowdsec
    log "CrowdSec bouncers registered:"
    cscli bouncers list || true
    log "NOTE: fail2ban and CrowdSec both watch sshd — harmless overlap, but you"
    log "      may disable fail2ban if you prefer CrowdSec alone:"
    log "      systemctl disable --now fail2ban"
    log "NOTE: to enroll this machine in the CrowdSec console (optional):"
    log "      cscli console enroll <your-enrollment-key>"
fi

# --------------------------------------------------------- unattended upgr. --
section "Enabling unattended security upgrades"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
cat > /etc/apt/apt.conf.d/52unattended-upgrades-local <<'EOF'
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "false";
EOF
systemctl enable --now unattended-upgrades

# --------------------------------------------------------- chrony (NTP) ------
section "Configuring NTP time sync with chrony"
# systemd-timesyncd conflicts with chrony — make sure it is out of the way
systemctl disable --now systemd-timesyncd 2>/dev/null || true
systemctl enable --now chrony 2>/dev/null || systemctl enable --now chronyd
# Ask chrony to step the clock now rather than slewing slowly
chronyc makestep >/dev/null 2>&1 || true
if chronyc waitsync 6 1.0 >/dev/null 2>&1; then
    log "chrony: clock synchronized ($(chronyc tracking | awk -F': ' '/^Reference ID/{print $2}'))"
else
    log "chrony: not yet synchronized — it will converge in the background; check 'chronyc tracking'"
fi

# --------------------------------------------------------- swap (optional) ---
section "Swap configuration (mode: $SWAP_MODE)"
SWAP_CREATED=""
if [[ "$SWAP_MODE" == "off" ]]; then
    log "swap setup disabled (--swap off)"
elif [[ -n "$(swapon --show --noheadings 2>/dev/null)" ]]; then
    log "swap already active — skipping:"
    swapon --show
else
    RAM_MB=$(free -m | awk '/^Mem:/{print $2}')
    SWAP_SIZE=""
    if [[ "$SWAP_MODE" == "auto" ]]; then
        if (( RAM_MB < 2048 )); then
            SWAP_SIZE="2G"
            log "RAM is ${RAM_MB}MB (< 2GB) — creating a ${SWAP_SIZE} swap file"
        else
            log "RAM is ${RAM_MB}MB (>= 2GB) — skipping swap (use --swap <size> to force)"
        fi
    else
        SWAP_SIZE="$SWAP_MODE"
        log "creating a ${SWAP_SIZE} swap file as requested"
    fi

    if [[ -n "$SWAP_SIZE" ]]; then
        SWAP_BYTES=$(numfmt --from=iec "$SWAP_SIZE")
        # fallocate is instant but unsupported on some filesystems — fall back to dd
        if ! fallocate -l "$SWAP_BYTES" /swapfile 2>/dev/null; then
            dd if=/dev/zero of=/swapfile bs=1M count=$((SWAP_BYTES / 1048576)) status=none
        fi
        chmod 600 /swapfile
        mkswap /swapfile >/dev/null
        swapon /swapfile
        grep -qE '^/swapfile\s' /etc/fstab || echo "/swapfile none swap sw 0 0" >> /etc/fstab
        SWAP_CREATED="$SWAP_SIZE"
        log "swap file active: $(swapon --show --noheadings | awk '{print $1, $3}')"
    fi
fi

# --------------------------------------------------------- MAC (AppArmor/SELinux)
section "Mandatory access control (mode: $MAC_MODE)"
SELINUX_REBOOT_NEEDED=0
case "$MAC_MODE" in
    apparmor)
        apt-get install -y apparmor apparmor-utils apparmor-profiles apparmor-profiles-extra
        systemctl enable --now apparmor
        # Default profiles ship in enforce mode; report current state
        if command -v aa-status >/dev/null; then
            log "AppArmor: $(aa-status --profiled 2>/dev/null || echo '?') profiles loaded, $(aa-status --enforced 2>/dev/null || echo '?') in enforce mode"
        fi
        ;;
    selinux)
        . /etc/os-release
        if [[ "${ID:-}" == "ubuntu" ]]; then
            log "WARNING: SELinux is poorly supported on Ubuntu — AppArmor is the native MAC."
            log "         Proceeding anyway as requested, but consider --mac apparmor."
        fi
        apt-get install -y selinux-basics selinux-policy-default
        selinux-activate
        SELINUX_REBOOT_NEEDED=1
        log "SELinux activated — a REBOOT is required, and the first boot will relabel"
        log "the filesystem (this can take a while). It starts in permissive mode;"
        log "check 'sestatus', review denials in /var/log/audit/audit.log, then run"
        log "'selinux-config-enforcing' and reboot again to enforce."
        ;;
    off)
        log "MAC setup skipped (--mac off)"
        ;;
esac

# --------------------------------------------------------- auditd ------------
section "Enabling auditd with baseline rules"
cat > /etc/audit/rules.d/hardening.rules <<'EOF'
## Baseline audit rules (harden-server.sh)
-D
-b 8192
-f 1

# Identity and privilege files
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers

# SSH and PAM configuration
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d/ -p wa -k sshd
-w /etc/pam.d/ -p wa -k pam

# Login records
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins

# Privileged command execution
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k privilege_escalation
-w /usr/bin/sudo -p x -k priv_cmd
-w /bin/su -p x -k priv_cmd

# Module loading and time changes
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules
-a always,exit -F arch=b64 -S adjtimex,settimeofday -k time_change

# Network environment changes
-w /etc/hosts -p wa -k network
-w /etc/network/ -p wa -k network

# Firewall and security tooling configuration
-w /etc/ufw/ -p wa -k firewall
-w /etc/fail2ban/ -p wa -k fail2ban
-w /etc/audit/ -p wa -k auditconfig

# File deletions by users
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete
EOF
augenrules --load || true
systemctl enable --now auditd
log "auditd rules loaded: $(auditctl -l 2>/dev/null | wc -l)"

# --------------------------------------------------------- sysctl & misc -----
section "Applying sysctl, shared-memory, and login policy hardening"

cat > /etc/sysctl.d/99-hardening.conf <<'EOF'
# --- Network hardening ---
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

# --- Kernel hardening ---
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
kernel.sysrq = 0
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2

# --- Memory / swap tuning ---
# Prefer RAM over swap; keep inode/dentry caches around longer.
vm.swappiness = 10
vm.vfs_cache_pressure = 50
EOF
sysctl --system >/dev/null

# Secure shared memory
if ! grep -q '/run/shm' /etc/fstab; then
    echo "tmpfs /run/shm tmpfs defaults,noexec,nosuid,nodev 0 0" >> /etc/fstab
fi

# Tighten default umask and password aging for future accounts
sed -ri 's/^UMASK\s+.*/UMASK           027/' /etc/login.defs
sed -ri 's/^PASS_MAX_DAYS\s+.*/PASS_MAX_DAYS   365/' /etc/login.defs
sed -ri 's/^PASS_MIN_DAYS\s+.*/PASS_MIN_DAYS   1/' /etc/login.defs
sed -ri 's/^PASS_WARN_AGE\s+.*/PASS_WARN_AGE   14/' /etc/login.defs

# Lock the root account password (console recovery still possible via provider)
passwd -l root >/dev/null || true

# --------------------------------------------------------- file permissions --
section "Tightening permissions on sensitive files"
# /etc/shadow & friends: 0640 root:shadow is the CIS Debian/Ubuntu benchmark
# (the shadow group has no members by default, so this is effectively root-only
# while keeping setgid helpers like unix_chkpwd working).
harden_perm() {  # harden_perm <path> <mode> <owner:group>
    if [[ -e "$1" ]]; then
        chmod "$2" "$1" && chown "$3" "$1"
        log "  $(stat -c '%a %U:%G %n' "$1")"
    fi
}
harden_perm /etc/shadow          640 root:shadow
harden_perm /etc/shadow-         640 root:shadow
harden_perm /etc/gshadow         640 root:shadow
harden_perm /etc/gshadow-        640 root:shadow
harden_perm /etc/passwd          644 root:root
harden_perm /etc/passwd-         600 root:root
harden_perm /etc/group           644 root:root
harden_perm /etc/group-          600 root:root
harden_perm /etc/ssh/sshd_config 600 root:root
harden_perm /etc/sudoers         440 root:root
harden_perm /etc/crontab         600 root:root
harden_perm /boot/grub/grub.cfg  600 root:root
harden_perm /boot/grub2/grub.cfg 600 root:root
chmod 600 /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true
chmod 750 /etc/sudoers.d 2>/dev/null || true
chmod 700 /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly 2>/dev/null || true

# --------------------------------------------------------- Docker (opt) ------
if [[ $INSTALL_DOCKER -eq 1 ]]; then
    section "Installing Docker CE + basic hardening"
    . /etc/os-release
    if [[ ! -f /etc/apt/sources.list.d/docker.list ]]; then
        install -m 0755 -d /etc/apt/keyrings
        curl -fsSL "https://download.docker.com/linux/${ID}/gpg" -o /etc/apt/keyrings/docker.asc
        chmod a+r /etc/apt/keyrings/docker.asc
        echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" \
            > /etc/apt/sources.list.d/docker.list
        apt-get update -y
    fi
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

    # Basic daemon hardening (docker-bench-security recommendations)
    install -d -m 755 /etc/docker
    cat > /etc/docker/daemon.json <<'EOF'
{
  "icc": false,
  "no-new-privileges": true,
  "live-restore": true,
  "userland-proxy": false,
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" }
}
EOF
    systemctl enable --now docker
    systemctl restart docker

    # docker group membership == root-equivalent; acceptable for the admin user
    usermod -aG docker "$NEW_USER"
    log "added $NEW_USER to the docker group (NOTE: docker group is root-equivalent)"

    log "WARNING: Docker's published ports (-p 0.0.0.0:...) bypass UFW by writing"
    log "         iptables rules directly. Bind services to 127.0.0.1 (-p 127.0.0.1:8080:80)"
    log "         or add restrictions in the DOCKER-USER chain."

    # Audit the docker setup with docker-bench-security
    BENCH_DIR=/opt/docker-bench-security
    if [[ ! -d "$BENCH_DIR" ]]; then
        git clone --depth 1 https://github.com/docker/docker-bench-security.git "$BENCH_DIR"
    fi
    log "running docker-bench-security (full log: /var/log/docker-bench.log)..."
    (cd "$BENCH_DIR" && sh docker-bench-security.sh -l /var/log/docker-bench.log) || true
fi

# --------------------------------------------------------- Lynis audit -------
if [[ $RUN_LYNIS -eq 1 ]]; then
    section "Running Lynis security audit"
    lynis audit system --quick --no-colors || true
    if [[ -r /var/log/lynis-report.dat ]]; then
        HARDENING_INDEX=$(grep -oP '^hardening_index=\K\d+' /var/log/lynis-report.dat || echo "?")
        SUGGESTIONS=$(grep -c '^suggestion\[\]' /var/log/lynis-report.dat || echo 0)
        WARNINGS=$(grep -c '^warning\[\]' /var/log/lynis-report.dat || echo 0)
        log "Lynis hardening index: ${HARDENING_INDEX}/100 — ${WARNINGS} warnings, ${SUGGESTIONS} suggestions"
        log "details: /var/log/lynis.log and /var/log/lynis-report.dat"
        log "review suggestions with: grep '^suggestion' /var/log/lynis-report.dat"
    fi
fi

# ---------------------------------------------------------------- summary ----
IP_ADDR=$(hostname -I 2>/dev/null | awk '{print $1}')
log ""
log "=============================================================="
log " Hardening complete. Full transcript: $LOG_FILE"
log ""
log "   New admin user : $NEW_USER (sudo$( [[ $INSTALL_DOCKER -eq 1 ]] && echo ", docker" ))"
log "   SSH            : port $SSH_PORT, public-key auth ONLY, root login disabled"
log "   Firewall       : UFW default deny incoming; allowed: ${SSH_PORT}/tcp ${EXTRA_PORTS[*]:-}"
log "   fail2ban       : sshd jail active (3 retries -> 24h ban)"
[[ $INSTALL_CROWDSEC -eq 1 ]] && log "   CrowdSec       : engine + firewall bouncer active"
log "   Updates        : unattended security upgrades enabled"
log "   Time sync      : chrony (systemd-timesyncd disabled)"
if [[ -n "$SWAP_CREATED" ]]; then
    log "   Swap           : ${SWAP_CREATED} swap file created — swappiness=10, vfs_cache_pressure=50"
else
    log "   Swap           : none created (mode: $SWAP_MODE) — swappiness=10, vfs_cache_pressure=50"
fi
[[ "$MAC_MODE" != "off" ]] && log "   MAC            : $MAC_MODE"
log "   Auditing       : auditd running with baseline rules"
log "   File perms     : /etc/shadow, sshd_config, sudoers, grub.cfg tightened"
[[ $INSTALL_DOCKER -eq 1 ]] && log "   Docker         : CE installed, daemon.json hardened, bench log: /var/log/docker-bench.log"
[[ $RUN_LYNIS -eq 1 ]] && log "   Lynis          : hardening index ${HARDENING_INDEX:-?}/100 (see /var/log/lynis.log)"
log ""
log " BEFORE closing this session, verify from another terminal:"
log "   ssh -p $SSH_PORT $NEW_USER@${IP_ADDR:-<server-ip>}"
log "   sudo whoami   (should print 'root')"
log ""
log " Re-check posture at any time with: sudo ./audit-server.sh --ssh-port $SSH_PORT --user $NEW_USER"
[[ $SELINUX_REBOOT_NEEDED -eq 1 ]] && log " *** SELinux: REBOOT REQUIRED to begin filesystem relabel ***"
log ""
log " NOTE: if this server sits behind a cloud security group (AWS/GCP/"
log " Azure/DO), open port $SSH_PORT there too and close 22."
log "=============================================================="
