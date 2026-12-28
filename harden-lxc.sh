#!/bin/sh
#
# harden-lxc.sh — baseline setup + hardening for Proxmox LXC containers
# running Debian (11/12), Ubuntu, or Alpine. Run INSIDE the container
# (pct enter <ctid> or via the console), as root.
#
# POSIX sh — works under dash and busybox ash (Alpine has no bash).
# Idempotent: safe to re-run at any time.
#
# Usage:
#   ./harden-lxc.sh --user deploy --pubkey-file ./id_ed25519.pub [options]
#
# Options:
#   --user <name>         non-root sudo user to create (required)
#   --pubkey <key>        OpenSSH public key for that user (or --pubkey-file)
#   --pubkey-file <path>  file containing the public key
#   --ssh-port <port>     SSH port (default 2222)
#   --allow-port <spec>   extra firewall allow rule, repeatable (443/tcp, 53/udp, 8080)
#   --skip-firewall       skip in-container firewall (use the Proxmox firewall instead)
#   --skip-lynis          skip the Lynis audit at the end
#
# What it does inside the container:
#   1. Full package update/upgrade (apt or apk)
#   2. Installs baseline tooling (sshd, sudo, fail2ban, firewall, curl, ...)
#   3. Creates a non-root sudo user (NOPASSWD, key-only) with your public key
#   4. SSH: custom port, root login disabled, public-key auth ONLY
#   5. Firewall default-deny incoming: UFW (Debian/Ubuntu) or nftables (Alpine)
#   6. fail2ban sshd jail (systemd backend on Debian, syslog on Alpine)
#   7. Automatic updates: unattended-upgrades (Debian) / daily apk upgrade cron (Alpine)
#   8. Best-effort sysctl hardening (namespaced net.* keys; kernel-global keys
#      are read-only in unprivileged LXCs and reported as skipped)
#   9. Tightens sensitive file permissions, locks the root password
#  10. Optional Lynis audit
#
# Deliberately NOT done here (host responsibilities — see summary output):
#   auditd, AppArmor/SELinux, swap, NTP/chrony, kernel-global sysctls.
#   The Proxmox host owns all of these for its containers.
#
# Everything is logged to /var/log/harden-lxc.log.
#
# IMPORTANT: keep your current console/SSH session open and verify you can
# log in as the new user on the new SSH port BEFORE disconnecting.

set -eu

# ------------------------------------------------------------------ config ---
SSH_PORT=2222
NEW_USER=""
PUBKEY=""
EXTRA_PORTS=""
DO_FIREWALL=1
RUN_LYNIS=1
LOG_FILE="/var/log/harden-lxc.log"

log() { echo "[$(date '+%F %T')] $*"; }
die() { echo "ERROR: $*" >&2; exit 1; }
STEP=0
section() { STEP=$((STEP + 1)); log ""; log "===== [$STEP] $* ====="; }
usage() { awk 'NR>1 { if (!/^#/) exit; sub(/^# ?/, ""); print }' "$0"; exit 1; }

# ------------------------------------------------- full-session audit log ----
# Re-exec piped through tee so every command's output is captured.
# This MUST happen before the arg loop below, which shifts "$@" away to nothing.
# --help and the root check are handled first so neither needs a log file.
for _arg in "$@"; do
    case "$_arg" in -h|--help) usage ;; esac
done
[ "$(id -u)" -eq 0 ] || die "must run as root"

if [ -z "${HARDEN_LXC_LOGGING:-}" ]; then
    HARDEN_LXC_LOGGING=1; export HARDEN_LXC_LOGGING
    touch "$LOG_FILE" && chmod 600 "$LOG_FILE"
    RC_FILE=$(mktemp)
    # set +e inside the subshell: without it errexit aborts before we can
    # record the child's status, leaving RC empty and exit refusing it.
    { set +e; "$0" "$@" 2>&1; echo $? > "$RC_FILE"; } | tee -a "$LOG_FILE"
    RC=$(cat "$RC_FILE" 2>/dev/null || true); rm -f "$RC_FILE"
    exit "${RC:-1}"
fi

# ------------------------------------------------------------------ args -----
while [ $# -gt 0 ]; do
    case "$1" in
        --user)          NEW_USER="$2"; shift 2 ;;
        --pubkey)        PUBKEY="$2"; shift 2 ;;
        --pubkey-file)   [ -r "$2" ] || die "cannot read pubkey file: $2"
                         PUBKEY="$(cat "$2")"; shift 2 ;;
        --ssh-port)      SSH_PORT="$2"; shift 2 ;;
        --allow-port)    EXTRA_PORTS="$EXTRA_PORTS $2"; shift 2 ;;
        --skip-firewall) DO_FIREWALL=0; shift ;;
        --skip-lynis)    RUN_LYNIS=0; shift ;;
        -h|--help)       usage ;;   # normally consumed by the pre-scan above
        *)               die "unknown argument: $1 (see --help)" ;;
    esac
done

[ -n "$NEW_USER" ]   || die "--user is required"
[ -n "$PUBKEY" ]     || die "--pubkey or --pubkey-file is required (prevents SSH lockout)"
echo "$NEW_USER" | grep -Eq '^[a-z_][a-z0-9_-]{0,31}$' || die "invalid username: $NEW_USER"
echo "$PUBKEY" | grep -Eq '^(ssh-(rsa|ed25519)|ecdsa-sha2) ' \
    || die "supplied key does not look like an OpenSSH public key"
for p in $EXTRA_PORTS; do
    echo "$p" | grep -Eq '^[0-9]+(/(tcp|udp))?$' \
        || die "invalid --allow-port spec: $p (use 443, 443/tcp, or 53/udp)"
done

# ------------------------------------------------------------------ OS -------
[ -r /etc/os-release ] || die "cannot detect distro (/etc/os-release missing)"
. /etc/os-release
case "${ID:-}" in
    debian|ubuntu) OS=debian ;;
    alpine)        OS=alpine ;;
    *)             die "unsupported distro: ${ID:-unknown} (Debian/Ubuntu/Alpine only)" ;;
esac

log "harden-lxc.sh starting — os=$OS user=$NEW_USER ssh_port=$SSH_PORT firewall=$DO_FIREWALL lynis=$RUN_LYNIS extra_ports=${EXTRA_PORTS:-none}"
log "full transcript: $LOG_FILE"

grep -qa 'container=' /proc/1/environ 2>/dev/null \
    || log "WARNING: this does not look like a container — continuing anyway"

# ------------------------------------------------------------------ helpers --
# Service management across systemd (Debian/Ubuntu LXC) and OpenRC (Alpine)
svc_enable() {  # svc_enable <name> [runlevel]
    if [ "$OS" = debian ]; then
        systemctl enable --now "$1" >/dev/null 2>&1 || systemctl restart "$1"
    else
        rc-update add "$1" "${2:-default}" >/dev/null 2>&1 || true
        rc-service "$1" restart >/dev/null 2>&1 || rc-service "$1" start >/dev/null 2>&1 || true
    fi
}
svc_restart() {
    if [ "$OS" = debian ]; then systemctl restart "$1"; else rc-service "$1" restart; fi
}

# --------------------------------------------------------- update / upgrade --
section "Updating system packages ($OS)"
if [ "$OS" = debian ]; then
    export DEBIAN_FRONTEND=noninteractive
    export NEEDRESTART_MODE=a
    apt-get update -y
    apt-get -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" \
            full-upgrade -y
    apt-get autoremove --purge -y
else
    apk update
    apk upgrade
fi

# --------------------------------------------------------- packages ----------
section "Installing baseline packages"
if [ "$OS" = debian ]; then
    apt-get install -y openssh-server sudo fail2ban ufw unattended-upgrades \
        curl ca-certificates vim procps
else
    apk add openssh sudo fail2ban nftables curl ca-certificates
fi

# --------------------------------------------------------- sudo user ---------
section "Creating sudo user '$NEW_USER'"
if id "$NEW_USER" >/dev/null 2>&1; then
    log "user $NEW_USER already exists — skipping creation"
else
    if [ "$OS" = debian ]; then
        adduser --disabled-password --gecos "" "$NEW_USER"
    else
        adduser -D -g "" -s /bin/ash "$NEW_USER"
    fi
fi
if [ "$OS" = debian ]; then
    usermod -aG sudo "$NEW_USER"
else
    addgroup "$NEW_USER" wheel 2>/dev/null || true
fi

# Passwordless sudo — the account has no password (key-only login)
mkdir -p /etc/sudoers.d && chmod 750 /etc/sudoers.d
grep -Eq '^[@#]includedir /etc/sudoers.d' /etc/sudoers \
    || echo '@includedir /etc/sudoers.d' >> /etc/sudoers
echo "$NEW_USER ALL=(ALL:ALL) NOPASSWD:ALL" > "/etc/sudoers.d/90-$NEW_USER"
chmod 440 "/etc/sudoers.d/90-$NEW_USER"
visudo -cf "/etc/sudoers.d/90-$NEW_USER" >/dev/null \
    || die "sudoers drop-in failed validation"

USER_HOME=$(getent passwd "$NEW_USER" | cut -d: -f6)
USER_GROUP=$(id -gn "$NEW_USER")
install -d -m 700 -o "$NEW_USER" -g "$USER_GROUP" "$USER_HOME/.ssh"
AUTH_KEYS="$USER_HOME/.ssh/authorized_keys"
touch "$AUTH_KEYS"
grep -qxF "$PUBKEY" "$AUTH_KEYS" || echo "$PUBKEY" >> "$AUTH_KEYS"
chmod 600 "$AUTH_KEYS"
chown "$NEW_USER:$USER_GROUP" "$AUTH_KEYS"
chmod 750 "$USER_HOME"

# --------------------------------------------------------- sshd hardening ----
section "Hardening sshd (port $SSH_PORT, key-only, no root)"
mkdir -p /etc/ssh/sshd_config.d && chmod 755 /etc/ssh/sshd_config.d
# Alpine's stock sshd_config has no Include directive — prepend one so the
# drop-in wins (first-obtained value takes precedence in sshd).
if ! grep -q 'Include /etc/ssh/sshd_config.d' /etc/ssh/sshd_config; then
    TMP=$(mktemp)
    { echo 'Include /etc/ssh/sshd_config.d/*.conf'; cat /etc/ssh/sshd_config; } > "$TMP"
    cat "$TMP" > /etc/ssh/sshd_config && rm -f "$TMP"
fi

cat > /etc/ssh/sshd_config.d/99-hardening.conf <<EOF
# Managed by harden-lxc.sh
Port $SSH_PORT

PermitRootLogin no
AllowUsers $NEW_USER

# Public-key auth only
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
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
EOF
chmod 600 /etc/ssh/sshd_config.d/99-hardening.conf
rm -f /etc/ssh/sshd_config.d/50-cloud-init.conf

[ "$OS" = alpine ] && ssh-keygen -A >/dev/null   # ensure host keys exist
$(command -v sshd || echo /usr/sbin/sshd) -t \
    || die "sshd config validation failed — NOT restarting sshd"
if [ "$OS" = debian ]; then
    systemctl restart ssh 2>/dev/null || systemctl restart sshd
else
    svc_enable sshd
    svc_restart sshd
fi

# --------------------------------------------------------- firewall ----------
if [ "$DO_FIREWALL" -eq 1 ]; then
    section "Configuring firewall (default deny incoming)"
    FIREWALL_OK=0
    if [ "$OS" = debian ]; then
        # No 'ufw reset': it deletes every rule already on this host, and all
        # this script knows about is SSH and --allow-port. Each command below is
        # idempotent by itself — an existing rule is kept, a missing one added.
        if ufw default deny incoming >/dev/null \
           && ufw default allow outgoing >/dev/null \
           && ufw limit "${SSH_PORT}/tcp" >/dev/null; then
            for p in $EXTRA_PORTS; do ufw allow "$p" >/dev/null; done
            ufw logging on >/dev/null
            if ufw --force enable >/dev/null 2>&1; then
                FIREWALL_OK=1
                ufw status verbose
            fi
        fi
    else
        {
            cat <<EOF
#!/usr/sbin/nft -f
# Managed by harden-lxc.sh
flush ruleset
table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;
        ct state established,related accept
        ct state invalid drop
        iif "lo" accept
        ip protocol icmp accept
        meta l4proto ipv6-icmp accept
        tcp dport $SSH_PORT accept
EOF
            for p in $EXTRA_PORTS; do
                port=${p%%/*}
                proto=${p##*/}
                [ "$proto" = "$p" ] && proto=tcp
                echo "        $proto dport $port accept"
            done
            cat <<'EOF'
    }
    chain forward {
        type filter hook forward priority 0; policy drop;
    }
    chain output {
        type filter hook output priority 0; policy accept;
    }
}
EOF
        } > /etc/nftables.nft
        if nft -c -f /etc/nftables.nft && nft -f /etc/nftables.nft; then
            svc_enable nftables
            FIREWALL_OK=1
            nft list ruleset | head -30
        fi
    fi
    if [ "$FIREWALL_OK" -eq 1 ]; then
        log "firewall active: deny incoming; allowed: ${SSH_PORT}/tcp ${EXTRA_PORTS:-}"
    else
        log "WARNING: in-container firewall could not be enabled (common in"
        log "         unprivileged LXCs without the needed capabilities)."
        log "         Use the Proxmox firewall for this container instead:"
        log "         Datacenter/Node -> CT -> Firewall -> default deny + allow ${SSH_PORT}/tcp"
    fi
else
    section "Firewall skipped (--skip-firewall)"
    log "remember to enforce default-deny on the Proxmox firewall for this CT"
fi

# --------------------------------------------------------- fail2ban ----------
section "Configuring fail2ban"
if [ "$OS" = debian ]; then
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
else
    # Alpine: no journald — busybox syslogd writes auth logs to /var/log/messages
    svc_enable syslog boot
    cat > /etc/fail2ban/jail.local <<EOF
[DEFAULT]
bantime   = 1h
findtime  = 10m
maxretry  = 5
backend   = auto
banaction = nftables-multiport

[sshd]
enabled  = true
port     = $SSH_PORT
logpath  = /var/log/messages
maxretry = 3
bantime  = 24h
EOF
fi
svc_enable fail2ban
svc_restart fail2ban || log "WARNING: fail2ban failed to (re)start — check 'fail2ban-client status'"

# --------------------------------------------------------- auto updates ------
section "Enabling automatic updates"
if [ "$OS" = debian ]; then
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
    svc_enable unattended-upgrades
else
    # Alpine has no security-only channel; a daily full 'apk upgrade' is the
    # standard practice for containers (rollback = restore CT snapshot/backup).
    cat > /etc/periodic/daily/apk-autoupgrade <<'EOF'
#!/bin/sh
{
    echo "=== $(date '+%F %T') ==="
    apk update -q && apk upgrade
} >> /var/log/apk-autoupgrade.log 2>&1
EOF
    chmod 755 /etc/periodic/daily/apk-autoupgrade
    svc_enable crond
    log "daily apk upgrade installed at /etc/periodic/daily/apk-autoupgrade (log: /var/log/apk-autoupgrade.log)"
fi

# --------------------------------------------------------- sysctl (best effort)
section "Applying sysctl hardening (best effort — LXC)"
mkdir -p /etc/sysctl.d
cat > /etc/sysctl.d/99-hardening.conf <<'EOF'
# Managed by harden-lxc.sh — keys the container cannot set are skipped at load
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
EOF
APPLIED=0; SKIPPED=0
while IFS= read -r line; do
    case "$line" in ''|\#*) continue ;; esac
    kv=$(echo "$line" | tr -d ' ')
    if sysctl -w "$kv" >/dev/null 2>&1; then
        APPLIED=$((APPLIED + 1))
    else
        SKIPPED=$((SKIPPED + 1))
    fi
done < /etc/sysctl.d/99-hardening.conf
[ "$OS" = alpine ] && rc-update add sysctl boot >/dev/null 2>&1 || true
log "sysctl: $APPLIED applied, $SKIPPED skipped (read-only in this container)"
log "kernel-global hardening (kernel.*, fs.*, vm.*) must be set on the Proxmox HOST"

# --------------------------------------------------------- file permissions --
section "Tightening permissions on sensitive files"
harden_perm() {  # harden_perm <path> <mode> <owner:group>
    [ -e "$1" ] || return 0
    chmod "$2" "$1" && chown "$3" "$1"
    log "  $(stat -c '%a %U:%G %n' "$1")"
}
if getent group shadow >/dev/null 2>&1; then
    harden_perm /etc/shadow  640 root:shadow
    harden_perm /etc/gshadow 640 root:shadow
else
    harden_perm /etc/shadow  600 root:root
    harden_perm /etc/gshadow 600 root:root
fi
harden_perm /etc/shadow-          600 root:root
harden_perm /etc/passwd           644 root:root
harden_perm /etc/passwd-          600 root:root
harden_perm /etc/group            644 root:root
harden_perm /etc/ssh/sshd_config  600 root:root
harden_perm /etc/sudoers          440 root:root
harden_perm /etc/crontab          600 root:root
harden_perm /etc/crontabs/root    600 root:root

# Lock the root password — access is via the sudo user or 'pct enter' from the
# host. Skipped where /etc/pve exists: there the root password is the 'root@pam'
# web-UI credential, and locking it locks you out of the interface.
if [ -d /etc/pve ]; then
    log "/etc/pve present — NOT locking the root password (it is the root@pam login)"
else
    passwd -l root >/dev/null 2>&1 || true
    log "root password locked (use 'pct enter <ctid>' from the Proxmox host for recovery)"
fi

# --------------------------------------------------------- Lynis (optional) --
LYNIS_INDEX=""
if [ "$RUN_LYNIS" -eq 1 ]; then
    section "Running Lynis security audit"
    if [ "$OS" = debian ]; then
        apt-get install -y lynis >/dev/null || true
    else
        apk add lynis >/dev/null 2>&1 || log "WARNING: lynis not available (enable the community repo)"
    fi
    if command -v lynis >/dev/null; then
        lynis audit system --quick --no-colors || true
        if [ -r /var/log/lynis-report.dat ]; then
            LYNIS_INDEX=$(grep '^hardening_index=' /var/log/lynis-report.dat | cut -d= -f2)
            log "Lynis hardening index: ${LYNIS_INDEX:-?}/100 (details: /var/log/lynis.log)"
        fi
    fi
fi

# ---------------------------------------------------------------- summary ----
IP_ADDR=$(hostname -i 2>/dev/null | awk '{print $1}')
log ""
log "=============================================================="
log " LXC hardening complete. Full transcript: $LOG_FILE"
log ""
log "   OS             : ${PRETTY_NAME:-$OS}"
log "   New admin user : $NEW_USER (sudo, NOPASSWD, key-only)"
log "   SSH            : port $SSH_PORT, public-key auth ONLY, root login disabled"
log "   fail2ban       : sshd jail active"
log "   Auto updates   : $( [ "$OS" = debian ] && echo unattended-upgrades || echo 'daily apk upgrade cron' )"
[ -n "$LYNIS_INDEX" ] && log "   Lynis          : hardening index ${LYNIS_INDEX}/100"
log ""
log " BEFORE closing this session, verify from another terminal:"
log "   ssh -p $SSH_PORT $NEW_USER@${IP_ADDR:-<container-ip>}"
log "   sudo whoami   (should print 'root')"
log ""
log " On the PROXMOX HOST (these cannot be done inside the container):"
log "   - keep the container UNPRIVILEGED (default) with apparmor confinement"
log "   - run auditd + kernel sysctl hardening on the host itself"
log "   - Proxmox firewall: default deny incoming for this CT if the"
log "     in-container firewall could not be enabled"
log "   - swap/memory limits: pct set <ctid> --memory <MB> --swap <MB>"
log "   - time sync: chrony/timesyncd on the host (containers inherit the clock)"
log "   - regular vzdump/PBS backups of this container"
log "=============================================================="
