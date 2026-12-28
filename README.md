# Server Hardening Scripts

Opinionated, idempotent baseline setup and security hardening for freshly
provisioned Linux hosts, plus a lifecycle audit to verify the posture stays
intact.

| Script | Target | Shell |
|---|---|---|
| [`harden-server.sh`](harden-server.sh) | Debian 11/12, Ubuntu 20.04–24.04 (VM / bare metal) | bash |
| [`harden-lxc.sh`](harden-lxc.sh) | Proxmox LXC containers — Debian, Ubuntu, Alpine | POSIX sh |
| [`harden-auditd.sh`](harden-auditd.sh) | auditd rules only — for hosts you don't want to run the full script against | bash |
| [`audit-server.sh`](audit-server.sh) | Posture check + remediation guidance for the above (systemd hosts) | bash |

All scripts are **idempotent** — safe to re-run at any time; they converge the
system to the desired state. Every run writes a full transcript (all command
output, not just status lines) to a log under `/var/log/`.
`audit-server.sh` changes nothing unless you pass `--remediate`.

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

# 4. Re-check posture any time (or via cron) — read-only, prints a fix for
#    every finding:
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
| `--ufw-on-pve` | off | Let the UFW section run on a Proxmox VE host (skipped by default) |

#### On a Proxmox VE host it deliberately does less

If `/etc/pve` exists, three steps change — each of them would otherwise take the
node off the network or out of its own web interface:

| Step | Normal host | Proxmox VE host |
|---|---|---|
| Root password | `passwd -l root` | **left set** — `root@pam` authenticates against it, so locking it removes the web UI, `pvesh`, and your TOTP emergency login |
| UFW | default deny + SSH + `--allow-port` | **skipped** unless `--ufw-on-pve` — the node's rules (8006/tcp from the management network, guest bridges, DNS, NFS exports) are not this script's to manage; `pve-firewall` is the native choice |
| `rp_filter` | `1` (strict) | `2` (loose) — strict mode blackholes the asymmetric return paths of bridged guests, a second uplink, or WireGuard |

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
   (`ufw limit`); allow-listed extra ports; logging on. Rules are **added, never
   reset** — an existing rule the script doesn't know about is left alone.
   Skipped entirely on a Proxmox VE host (see above).
6. **fail2ban** — sshd jail on the custom port, 3 retries → 24h ban.
7. **CrowdSec** *(optional)* — official packagecloud repo added with a signed
   keyring (not `curl … | sh`), engine + iptables firewall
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
12. **auditd** — delegates to [`harden-auditd.sh`](harden-auditd.sh), which must
    sit next to this script. The ruleset lives in one place and one file only:
    two scripts writing two rule files is what produced duplicate rules, a load
    that aborts partway, and auditd failing to start at the *next* boot. A
    `99-hardening.rules` left by an older version of this script is moved aside.
    Called with `--no-conf`; run `harden-auditd.sh` directly if you also want the
    log-retention and `--grub` tuning. Skipped inside a container.
13. **Kernel/sysctl hardening** — rp_filter (strict, or loose on a PVE host),
    syncookies, no redirects/source-routing, ASLR, kptr/dmesg restriction,
    ptrace scope, protected symlinks/FIFOs, suid_dumpable off;
    `noexec,nosuid,nodev` on **`/dev/shm`** (systemd mounts the real tmpfs
    there — `/run/shm` is only a symlink to it, so an fstab entry for that path
    does nothing); umask 027 and password-aging in `login.defs`; root password
    locked (except on a PVE host).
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

Like `harden-server.sh`, the firewall rules are added rather than reset, and the
root password is left set if `/etc/pve` is visible inside the container.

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

## harden-auditd.sh

Standalone auditd hardening, split out of `harden-server.sh` for hosts you do
**not** want to run the full hardening script against — an existing production
box, a Docker/reverse-proxy host, a Proxmox node. It touches auditd and nothing
else, and it does not install packages.

```
sudo ./harden-auditd.sh [--quiet-rules] [--immutable] [--no-conf] [--grub] [--dry-run] [--revert]
```

| Option | Description |
|---|---|
| `--quiet-rules` | Omit the two high-volume rules (`execve` privilege escalation, user file deletions) — use on busy container/CI hosts |
| `--immutable` | Append `-e 2`: rules cannot change until reboot. Use once the ruleset is stable |
| `--no-conf` | Don't touch `/etc/audit/auditd.conf` (rules only) |
| `--grub` | Add `audit=1 audit_backlog_limit=8192` to the kernel command line, so events generated *before* auditd starts are buffered instead of counted as `lost`. Writes a GRUB drop-in; takes effect after a **reboot** |
| `--dry-run` | Print the ruleset and a diff against the current file; write nothing |
| `--revert` | Remove the installed rules file and reload |

Writes `/etc/audit/rules.d/hardening.rules` (backing up any previous copy) with
watches on identity files, sudoers, sshd config, PAM, login records, privileged
commands, module loading, time changes, network config, firewall/security
tooling config, the persistence locations you'd hunt in an incident (systemd
units, cron, `ld.so.preload`/`ld.so.conf.d`, root's `authorized_keys`), and
`/etc/pve` guest configs on a Proxmox node. Also raises audit log retention to
5 × 50 MB, since Debian's stock 5 × 8 MB is a few hours on a busy host, and the
kernel backlog to 16384.

Coverage details worth knowing:

- **32-bit syscalls too.** Every syscall rule is emitted for `arch=b32` as well
  as `b64` on x86 — calling the 32-bit entry point is a standard way past rules
  written only for 64-bit. Other architectures get `b64` only, because a kernel
  without `CONFIG_COMPAT` *rejects* a `b32` rule, and one rejection aborts the
  rest of the file.
- **Module loading by syscall, not just by binary.** Watching `insmod` /
  `modprobe` misses anyone who calls `init_module` / `finit_module` /
  `delete_module` directly, so both are covered.
- **Real paths.** Every path is resolved with `readlink -f` first: on Debian
  12/13 `/bin` and `/sbin` are symlinks into `/usr`, and the kernel matches the
  real path — a watch on `/bin/su` would never fire. Rules that collapse onto
  the same target after resolving (`insmod`, `rmmod` and `modprobe` are all one
  `kmod` binary) are de-duplicated, because the kernel refuses a duplicate rule
  and aborts everything after it.
- **Debian 13 login records.** `lastlog` and `wtmp` were replaced by lastlog2
  and wtmpdb, so `/var/lib/lastlog/lastlog2.db` and `/var/lib/wtmpdb/wtmp.db`
  are watched alongside the old paths; whichever exists is used.

Four things it handles that a hand-rolled `augenrules --load` does not:

- **The "No change" trap.** `augenrules` only reloads when its generated output
  differs from `/etc/audit/audit.rules`. On a stock Debian box `rules.d/audit.rules`
  holds only `-D`/`-b`/`-f`, so `augenrules --load` prints `No change`, exits 0,
  and leaves you with **zero rules**. This script verifies with `auditctl -l`
  afterwards and falls back to `auditctl -R`.
- **Modern rule syntax.** Emits `-a always,exit -F path=… -F perm=… -F key=…`
  rather than legacy `-w` watches, which auditd 3.1+ warns about (`Old style
  watch rules are slower`) once per rule.
- **Missing paths.** A rule naming a path the host doesn't have (`/etc/ufw` on a
  box without UFW) is rejected by the kernel and aborts the rest of the file, so
  those rules are skipped and reported instead of emitted.
- **Partial loads.** A load that stops at a bad rule is a **failure**, not a
  note: `augenrules`' exit code is honoured, and the kernel's rule count is
  compared with the file's. This is the trap that bites later — the script used
  to exit 0 while leaving `audit-rules.service` to fail at the next boot. It
  also warns when another file in `/etc/audit/rules.d` defines rules or its own
  `-D`/`-b`/`-f`, since everything there is concatenated into one ruleset and a
  duplicate aborts the load.

Exit code `0` means rules were verified loaded, not merely written. Ends with
the `ausearch`/`aureport` commands for reading what it collects.
**Log:** `/var/log/harden-auditd.log`

---

## audit-server.sh

Lifecycle audit — verifies everything above is still present and *actually
running* (e.g. SSH policy is read from the effective `sshd -T` output, not just
the config file). Read-only and cron-friendly by default; every finding comes
with the commands that fix it.

```
sudo ./audit-server.sh [--ssh-port 2222] [--user deploy] [--lynis] \
     [--lynis-details] [--fix-script FILE] [--remediate [--dry-run]]
```

| Option | Description |
|---|---|
| `--ssh-port <port>` | Expected SSH port (default 2222) |
| `--user <name>` | Expected admin user — enables AllowUsers/group/key checks |
| `--lynis` | Run a fresh Lynis scan instead of reading the last report |
| `--lynis-details` | Print every Lynis warning **and** suggestion with its test ID and a remediation for each |
| `--fix-script <path>` | Write the proposed commands to a review-before-you-run script (mode 700, nothing executed) |
| `--remediate` | Apply the fixes classified `[auto]`. Off by default |
| `--dry-run` | With `--remediate`, print what would run and execute nothing |

Checks: sshd policy + listener, admin user + keys + root lock, UFW state and
rules, fail2ban jail + ban count, CrowdSec engine/bouncer/decisions (if
installed), unattended-upgrades + apt timers, chrony sync, swap + swappiness,
AppArmor/SELinux state, auditd + rule count, sysctl spot checks, sensitive
file permissions, Docker daemon hardening + containers exposing ports on all
interfaces, pending security updates, reboot-required, and the Lynis report
itemised warning-by-warning.

- Output: `[PASS]` / `[WARN]` / `[FAIL]` per check, then a **Remediation
  guidance** section that repeats every WARN/FAIL with the exact commands, the
  reason it matters, and the trade-off if the current state is deliberate.
- **Exit code:** `0` = no failures, `1` = at least one FAIL — wire it into
  monitoring. Reflects the state observed *before* any remediation.
- **Container-aware:** inside an LXC it skips host-managed subsystems
  (chrony, swap, auditd, MAC, kernel sysctls) instead of reporting false
  failures. Works on Debian-family systemd hosts; for Alpine LXCs rely on the
  `harden-lxc.sh` summary.
- **Proxmox-aware:** on a PVE host `rp_filter=2` (loose mode, which
  bridged/asymmetric guest routing needs) passes as OK rather than being
  flagged, and locking the root password is never applied automatically —
  `root@pam` is the web-UI login.
- **Log:** appends to `/var/log/server-audit.log`.

### Remediation classes

Every finding is tagged, and `--remediate` only touches the first class:

| Class | Meaning |
|---|---|
| `[auto]` | Idempotent, cannot cost you remote access, no reboot — e.g. `chmod 600` on `sshd_config`, a missing UFW rule for the SSH port, a `sysctl` value, enabling an installed-but-stopped service, locking the root password |
| `[manual]` | Printed only. Anything touching sshd config, firewall defaults, key material, the kernel cmdline, package upgrades, or needing a judgement call |

**`--remediate` never installs software.** Deploying tooling (fail2ban,
CrowdSec, auditd, Lynis, Docker) is `harden-server.sh`'s job; the auditor
reports what is missing and fixes misconfiguration of what is already there.
That rule is enforced at run time — a command that would install a package is
refused even if a check is misclassified, and the finding is skipped whole
rather than half-applied.

```bash
# see what would change, change nothing
sudo ./audit-server.sh --ssh-port 2222 --user deploy --remediate --dry-run

# apply the safe subset, then re-audit to confirm
sudo ./audit-server.sh --ssh-port 2222 --user deploy --remediate
sudo ./audit-server.sh --ssh-port 2222 --user deploy
```

### Reading the Lynis result

`--lynis` gives you a hardening index; the index alone is not actionable, so the
audit also itemises the report:

- **Warnings** are always listed with their test ID, the finding text, and a
  concrete fix.
- **Suggestions** are listed as IDs only unless you pass `--lynis-details`,
  which prints the full text plus a remediation for each.
- Raw sources on the host: `/var/log/lynis-report.dat` (machine-readable
  `warning[]=` / `suggestion[]=` lines) and `/var/log/lynis.log` (full
  transcript of every test). `sudo lynis show details <TEST-ID>` explains any
  single test.

The index is a ratio of tests passed to tests attempted, not a grade. A host
that deliberately declines suggestions (USB storage kept for backups, SSH
forwarding kept for tunnels, no separate `/home` partition) will sit in the 70s
and that can be the correct answer. Fix warnings first; treat suggestions as a
menu.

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
harden-auditd.sh   # auditd ruleset only, standalone (bash, systemd hosts)
audit-server.sh    # recurring posture audit + remediation guidance (bash, systemd)
test/
  harden-auditd.test.sh   # stubbed self-check: no root, no kernel, no /etc
README.md
```

Run the auditd self-check on any Linux box before you push a rule change — it
stubs `auditctl`/`augenrules` and asserts that a partial load fails and that the
ruleset has no duplicate rules:

```bash
./test/harden-auditd.test.sh
```
