# Server Hardening Scripts

Opinionated, idempotent baseline setup and security hardening for freshly
provisioned Linux hosts, plus a lifecycle audit to verify the posture stays
intact.

| Script | Target | Shell |
|---|---|---|
| [`harden-server.sh`](harden-server.sh) | Debian 11/12, Ubuntu 20.04–24.04 (VM / bare metal) | bash |
| [`harden-lxc.sh`](harden-lxc.sh) | Proxmox LXC containers — Debian, Ubuntu, Alpine | POSIX sh |
| [`audit-server.sh`](audit-server.sh) | Read-only posture check for the above (systemd hosts) | bash |

All scripts are **idempotent** — safe to re-run at any time; they converge the
system to the desired state. Every run writes a full transcript (all command
output, not just status lines) to a log under `/var/log/`.

---

## Quick start

```bash
# 1. Copy the scripts and your SSH public key to the new server, then:
chmod +x harden-server.sh audit-server.sh

# 2. Harden (keep this session open!)
sudo ./harden-server.sh --user deploy --pubkey-file ./id_ed25519.pub \
     --allow-port 443/tcp

# 3. From a SECOND terminal, verify before disconnecting:
ssh -p 2222 deploy@<server-ip>
sudo whoami        # -> root

# 4. Re-check posture any time (or via cron):
sudo ./audit-server.sh --ssh-port 2222 --user deploy
```

For a Proxmox container, from the host:

```bash
pct push <ctid> harden-lxc.sh /root/harden-lxc.sh
pct push <ctid> id_ed25519.pub /root/id_ed25519.pub
pct enter <ctid>
chmod +x /root/harden-lxc.sh
/root/harden-lxc.sh --user deploy --pubkey-file /root/id_ed25519.pub
```

> **Lockout safety:** the hardening scripts refuse to run without a public
> key, and they validate the sshd config (`sshd -t`) *before* restarting the
> daemon. Even so — always verify the new login from a second session before
> closing the one you ran the script in. If the server is behind a cloud
> security group (AWS/GCP/Azure/DO) or the Proxmox firewall, open the new SSH
> port there and close 22.

---

## harden-server.sh

Full baseline for a VM or bare-metal server.

```
sudo ./harden-server.sh --user <name> (--pubkey "<key>" | --pubkey-file <path>) [options]
```

| Option | Default | Description |
|---|---|---|
| `--user <name>` | *(required)* | Non-root sudo user to create |
| `--pubkey <key>` / `--pubkey-file <path>` | *(required)* | OpenSSH public key for that user |
| `--ssh-port <port>` | `2222` | SSH listening port |
| `--allow-port <spec>` | — | Extra UFW allow rule, repeatable (`443/tcp`, `51820/udp`) |
| `--swap <mode>` | `auto` | `auto` = 2G swap file only if RAM < 2GB and none exists; `off`; or a size (`2G`, `512M`) |
| `--mac <mode>` | `apparmor` | `apparmor`, `selinux`, or `off` |
| `--crowdsec` | off | Install CrowdSec engine + firewall bouncer |
| `--docker` | off | Install Docker CE + daemon hardening + docker-bench-security |
| `--skip-lynis` | runs | Skip the final Lynis audit |

### What it configures

1. **Updates** — `apt full-upgrade`, autoremove, autoclean; non-interactive
   (`needrestart` prompts suppressed).
2. **Essential packages** — fail2ban, ufw, auditd, unattended-upgrades,
   chrony, lynis, pwquality, rsyslog, and basic tooling.
3. **Admin user** — non-root, in `sudo` group, key-only login with a validated
   `NOPASSWD` sudoers drop-in (the account has no password, same convention as
   cloud images).
4. **SSH** — custom port, `PermitRootLogin no`, public-key auth **only**
   (password/keyboard-interactive disabled), `AllowUsers` restricted to the
   admin user, MaxAuthTries 3, forwarding/X11 off. Removes cloud-init's
   password-auth drop-in. Config validated before restart.
5. **UFW** — default deny incoming / allow outgoing; SSH port rate-limited
   (`ufw limit`); allow-listed extra ports; logging on.
6. **fail2ban** — sshd jail on the custom port, 3 retries → 24h ban.
7. **CrowdSec** *(optional)* — official repo, engine + iptables firewall
   bouncer (coexists with UFW), sshd/linux collections. Note: fail2ban and
   CrowdSec both watching sshd is harmless overlap; disable fail2ban if you
   prefer CrowdSec alone.
8. **Automatic updates** — unattended-upgrades daily security patches, unused
   kernel/dependency cleanup, auto-reboot off.
9. **Time sync** — chrony (systemd-timesyncd disabled), immediate clock step,
   sync verified.
10. **Swap** — optional swap file (fallocate with dd fallback, fstab entry)
    with `vm.swappiness=10`, `vm.vfs_cache_pressure=50`.
11. **MAC** — AppArmor enabled with extra profiles (default). SELinux mode
    installs `selinux-basics` and activates it — **requires a reboot +
    filesystem relabel, starts permissive, and is not recommended on Ubuntu**.
12. **auditd** — baseline ruleset: identity files, sudoers, SSH/PAM config,
    privileged execs, module loading, time changes, network config,
    firewall/fail2ban config, user file deletions.
13. **Kernel/sysctl hardening** — rp_filter, syncookies, no
    redirects/source-routing, ASLR, kptr/dmesg restriction, ptrace scope,
    protected symlinks/FIFOs, suid_dumpable off; secure `/run/shm`; umask 027
    and password-aging in `login.defs`; root password locked.
14. **Sensitive file permissions** — `/etc/shadow` & `gshadow` to
    `640 root:shadow` (CIS Debian benchmark — the shadow group is empty by
    default, so effectively root-only), `sshd_config` 600, `sudoers` 440,
    `grub.cfg` 600, passwd/group backups 600, cron dirs 700.
15. **Docker** *(optional)* — Docker CE from the official repo (keyring, not
    curl-pipe), hardened `daemon.json` (`no-new-privileges`, `icc: false`,
    `live-restore`, `userland-proxy: false`, log rotation), admin user added
    to the docker group, then runs
    [docker-bench-security](https://github.com/docker/docker-bench-security)
    (log: `/var/log/docker-bench.log`).
16. **Lynis audit** — final scan with the hardening index, warning and
    suggestion counts reported in the summary.

**Log:** `/var/log/harden-server.log`

### Things to know

- **Docker bypasses UFW.** Published ports (`-p 0.0.0.0:...`) are written
  straight into iptables. Bind to loopback (`-p 127.0.0.1:8080:80`) or
  restrict via the `DOCKER-USER` chain. The audit script flags offending
  containers.
- **docker group = root-equivalent.** The admin user gets it because they
  already have sudo; don't add anyone else casually.
- **`AllowTcpForwarding no`** breaks SSH tunnels (`-L`/`-R`). Flip it in the
  sshd drop-in if you rely on port forwarding.
- **A reboot may be pending** after the first run (kernel upgrade). The audit
  script tells you.

---

## harden-lxc.sh

Same philosophy, adapted to Proxmox LXC constraints. POSIX sh — runs under
dash and busybox ash (Alpine has no bash). Run **inside** the container as
root.

```
./harden-lxc.sh --user <name> (--pubkey "<key>" | --pubkey-file <path>) [options]
```

| Option | Default | Description |
|---|---|---|
| `--user`, `--pubkey`, `--pubkey-file`, `--ssh-port`, `--allow-port` | as above | Same semantics as harden-server.sh |
| `--skip-firewall` | off | Skip the in-container firewall (use the Proxmox firewall) |
| `--skip-lynis` | runs | Skip the Lynis audit |

### Per-distro behavior

| Control | Debian/Ubuntu LXC | Alpine LXC |
|---|---|---|
| Updates | apt full-upgrade + unattended-upgrades | apk upgrade + daily cron (`/etc/periodic/daily/apk-autoupgrade`) |
| Sudo user | `sudo` group | `wheel` group |
| SSH | drop-in config, key-only, custom port | same; also prepends the missing `Include` directive and generates host keys |
| Firewall | UFW default-deny | generated nftables ruleset (default-drop input) |
| fail2ban | systemd/journald backend | syslog backend on `/var/log/messages`, nftables ban action |
| Services | systemd | OpenRC |

If the in-container firewall can't be enabled (common in unprivileged LXCs
without the needed capabilities), the script says so and points you to the
Proxmox firewall instead of failing.

### Deliberately NOT done in a container

These are host responsibilities — an unprivileged LXC physically can't own
them. The script's summary prints this checklist:

- **auditd** — the kernel audit subsystem isn't namespaced; run it on the host
- **AppArmor/SELinux** — Proxmox confines the container from the host
- **Kernel-global sysctls** (`kernel.*`, `fs.*`, `vm.*`) — set on the host;
  namespaced `net.*` keys *are* applied in-container, best-effort
- **Swap / memory limits** — `pct set <ctid> --memory <MB> --swap <MB>`
- **Time sync** — containers inherit the host clock; run chrony on the host
- **Backups** — vzdump / Proxmox Backup Server

**Log:** `/var/log/harden-lxc.log`

---

## audit-server.sh

Read-only lifecycle audit — verifies everything above is still present and
*actually running* (e.g. SSH policy is read from the effective `sshd -T`
output, not just the config file). Makes no changes; cron-friendly.

```
sudo ./audit-server.sh [--ssh-port 2222] [--user deploy] [--lynis]
```

| Option | Description |
|---|---|
| `--ssh-port <port>` | Expected SSH port (default 2222) |
| `--user <name>` | Expected admin user — enables AllowUsers/group/key checks |
| `--lynis` | Run a fresh Lynis scan instead of reading the last report |

Checks: sshd policy + listener, admin user + keys + root lock, UFW state and
rules, fail2ban jail + ban count, CrowdSec engine/bouncer/decisions (if
installed), unattended-upgrades + apt timers, chrony sync, swap + swappiness,
AppArmor/SELinux state, auditd + rule count, sysctl spot checks, sensitive
file permissions, Docker daemon hardening + containers exposing ports on all
interfaces, pending security updates, reboot-required, Lynis hardening index
(with staleness warning).

- Output: `[PASS]` / `[WARN]` / `[FAIL]` per check + counted summary.
- **Exit code:** `0` = no failures, `1` = at least one FAIL — wire it into
  monitoring.
- **Container-aware:** inside an LXC it skips host-managed subsystems
  (chrony, swap, auditd, MAC, kernel sysctls) instead of reporting false
  failures. Works on Debian-family systemd hosts; for Alpine LXCs rely on the
  `harden-lxc.sh` summary.
- **Log:** appends to `/var/log/server-audit.log`.

Weekly cron example:

```bash
# /etc/cron.d/server-audit — Mondays 06:00, mail/alert on failure via exit code
0 6 * * 1 root /opt/hardening/audit-server.sh --ssh-port 2222 --user deploy || logger -p auth.err "server-audit FAILED"
```

---

## Testing before you trust it

These scripts are desk-checked and syntax-validated but you should burn one
run on a throwaway VM/CT per platform before putting them in a provisioning
flow:

1. Snapshot the fresh instance.
2. Run the hardening script; read the transcript in `/var/log/`.
3. Run `audit-server.sh` — expect all PASS (plus possibly "reboot required").
4. Re-run the hardening script — it should complete cleanly with no duplicate
   users/rules/fstab lines (idempotency check).
5. Verify key-only login on the new port, confirm password auth is refused
   (`ssh -o PreferredAuthentications=password` should fail), confirm `sudo`
   works.

## Repository layout

```
harden-server.sh   # VM / bare-metal hardening (bash, Debian/Ubuntu)
harden-lxc.sh      # Proxmox LXC hardening (POSIX sh, Debian/Ubuntu/Alpine)
audit-server.sh    # recurring read-only posture audit (bash, systemd hosts)
README.md
```
