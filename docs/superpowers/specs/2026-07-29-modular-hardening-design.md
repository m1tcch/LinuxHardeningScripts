# Modular hardening — design

Date: 2026-07-29
Status: approved for planning

## Problem

The hardening scripts are all-or-nothing. `harden-server.sh` and `harden-lxc.sh`
both hard-require `--user` and `--pubkey` before doing anything, so there is no
way to re-harden one subsystem — "just fix UFW", "just reload the auditd rules",
"just install and harden Docker" — on a host that is already partially hardened,
or that was hardened by hand.

Three secondary problems fall out of the same shape:

- `harden-server.sh` contains an inline auditd step that is strictly worse than
  the standalone `harden-auditd.sh` (it hits the `augenrules --load` "No change"
  trap that `harden-auditd.sh` exists to work around).
- Neither hardening script handles socket-activated sshd, so on Ubuntu 22.10+
  they report success while leaving the host listening on port 22.
- `harden-lxc.sh` assumes every container is a Proxmox LXC in its user-facing
  guidance.

## Goals

- Run any subset of the hardening work, repeatedly, without supplying
  credentials the selected subset does not need.
- Preserve the current invocations verbatim. Someone running today's command
  line tomorrow gets today's behaviour.
- Keep each script a single self-contained file that can be copied to a host.
  No shared library — the portability is a deliberate property of the repo.

## Non-goals

- Security level tiers (low/moderate/high/paranoid). Rejected: combinatorial
  test surface against a linear increase in expressiveness.
- Ubuntu Pro, USG, and ESM integration. Wrong audience.
- Package/service cruft removal.
- AIDE, USBGuard, rkhunter/ClamAV, PSAD, IPv6 disable.
- Kernel cmdline (GRUB) hardening and `/tmp` `/proc` `/home` `/var` mount
  hardening. Risks documented in "Deferred work" below for future
  reconsideration; not implemented now.

---

## 1. Module system

### Model

Each script gains a list of named modules. Selection is by flag; the default
set is exactly today's behaviour.

```
--list-modules        print modules, default state, and requirements; exit
--only  <a,b,c>       run only these modules
--skip  <a,b>         run the default set minus these
--dry-run             print what each selected module would do; change nothing
```

`--only` and `--skip` are mutually exclusive.

### Modules — harden-server.sh

| Module | Default | Requires | Notes |
|---|---|---|---|
| `update` | on | apt | full-upgrade, autoremove, autoclean |
| `packages` | on | apt | baseline tooling |
| `user` | on | — | admin user, sudoers drop-in, authorized_keys |
| `ssh` | on | — | sshd drop-in, socket-activation handling |
| `sshcrypto` | on | `ssh` | algorithms, host keys, moduli |
| `ufw` | on | apt | default deny, rate-limited SSH port |
| `fail2ban` | on | apt | sshd jail |
| `updates` | on | apt | unattended-upgrades |
| `chrony` | on | apt | NTP |
| `swap` | on | — | honours `--swap` |
| `mac` | on | apt | honours `--mac` |
| `auditd` | on | — | absorbed from `harden-auditd.sh` |
| `sysctl` | on | — | `99-hardening.conf` |
| `kernelmod` | on | — | module blacklist |
| `pam` | on | — | `su` restriction, pwquality |
| `shm` | on | — | `/dev/shm` mount options |
| `perms` | on | — | file modes, `login.defs`, root lock |
| `crowdsec` | **off** | apt | enabled by `--crowdsec` |
| `docker` | **off** | apt | enabled by `--docker` |
| `lynis` | on | apt | disabled by `--skip-lynis` |

### Modules — harden-lxc.sh

Subset: `update packages user ssh sshcrypto firewall fail2ban updates sysctl
pam shm perms lynis`.

`chrony swap mac auditd kernelmod crowdsec docker` do not exist here. Naming a
non-existent module in `--only` is an error listing the valid names, not a
silent no-op. Modules that exist on the server script and are host
responsibilities in a container are reported in the summary (§6).

### Backward compatibility

`--crowdsec` and `--docker` flip their module's default from off to on;
`--skip-lynis` is an alias for `--skip lynis`. Every current invocation
produces current behaviour.

`--only` names the selected set exactly and ignores those defaults, so
`--only crowdsec` runs CrowdSec whether or not `--crowdsec` is also given, and
`--only ufw --docker` runs UFW alone. This keeps one rule — with `--only`, what
you name is what runs — rather than making the reader reason about two
interacting mechanisms.

### Credential requirements move to the module

This is the core of the change. Argument validation runs *after* module
selection and asks only what the selected modules need.

- **`user`** requires `--user`. `--pubkey`/`--pubkey-file` is required only when
  the account does not already exist with at least one syntactically valid key
  in `authorized_keys`. When the account already has a key and no `--pubkey` is
  given, the module reports the existing key fingerprint and makes no change.
  Supplying a key already present remains a no-op.
- **`ssh`** requires an `AllowUsers` value, resolved in order: `--user`; else
  the existing `AllowUsers` in `/etc/ssh/sshd_config.d/99-hardening.conf`; else
  **refuse and exit non-zero**. It must never write a drop-in that would lock
  the operator out, and must never silently widen access.
- **Every other module requires neither.** `--only ufw,auditd` runs with no
  credential arguments at all.

### Distro gating moves to the module

`harden-server.sh` currently exits at entry on any non-Debian-family host. That
gate moves to the modules marked "Requires: apt". `--only auditd`, `--only
sysctl`, `--only perms`, `--only pam`, `--only shm` therefore still work on a
non-Debian systemd host — which is what makes deleting `harden-auditd.sh`
lossless.

### Dry-run mechanics

A `run()` wrapper carries every mutating command. Under `--dry-run` it prints
and does not execute. Modules must not mutate outside `run()`, including
heredoc-to-file writes, which route through a `write_file()` helper that under
dry-run prints a diff against the current contents.

`--dry-run` in a container or on a host missing a subsystem still prints the
plan; it does not need the end state to be reachable.

### Module contract

Each module is a shell function with a fixed shape: a `needs_*` guard, the work
inside `run()`/`write_file()`, and a summary line contributed to the final
report. Dependencies are declared, not implied — selecting `sshcrypto` without
`ssh` is a warning-and-skip, matching the behaviour fortress adopted in v5.2
after silent dependency re-inclusion proved to be a footgun.

---

## 2. Absorbing harden-auditd.sh

`harden-auditd.sh` is deleted. Its logic becomes the `auditd` module, and the
inline ruleset currently at `harden-server.sh:371-419` is discarded in favour of
it. Specifically retained:

- Verification that rules are *loaded* (`auditctl -l`) rather than merely
  written, with the `auditctl -R` fallback when `augenrules --load` reports
  "No change" and leaves zero rules active.
- Modern `-a always,exit -F path=…` syntax rather than legacy `-w` watches.
- Pruning of rules naming paths absent on the host, which would otherwise be
  rejected by the kernel and abort the remainder of the file.
- Raised log retention (5 × 50 MB).

Flags carried over: `--quiet-rules`, `--immutable`, `--no-conf`, `--revert`
(the last as `--only auditd --revert`). `--dry-run` is now global.

The module installs `auditd` when absent unless `--no-install` is given, which
is a superset of the old script's behaviour (it never installed).

README gains a migration line mapping the old invocation to the new one.

---

## 3. SSH crypto hardening

New `sshcrypto` module, in both hardening scripts.

- Set `KexAlgorithms`, `Ciphers`, `MACs`, and `HostKeyAlgorithms` to a strong
  set aligned with the ssh-audit hardening guides. Today these are unset, so the
  host inherits distro defaults including algorithms ssh-audit flags.
- Remove DSA and ECDSA host keys, keeping Ed25519 and RSA. Regenerate RSA at
  4096 bits if shorter.
- Filter `/etc/ssh/moduli` to entries ≥3072 bits, via a temp file and atomic
  rename, and only when the result is non-empty.
- The exact algorithm lists are pinned in one clearly-marked block per script so
  the two stay comparable by eye. A repo check (§7) asserts they match.

Algorithm selection targets OpenSSH 8.2+ (Ubuntu 20.04 and Debian 11 forward).
Where an algorithm is unavailable on an older build, `sshd -t` validation
catches it before restart — the existing validate-before-restart discipline is
preserved and extended to this module.

---

## 4. Ubuntu socket-activation fix

On Ubuntu 22.10+ (including 24.04 LTS) `ssh.socket` owns the listening port and
the `Port` directive in `sshd_config` is ignored. Both hardening scripts
currently write `Port` and restart `ssh`, then report success on a host still
listening on 22.

The `ssh` module gains:

1. Detection of an enabled/active `ssh.socket`.
2. Resolution — write a `ListenStream=` override for the socket, or disable the
   socket and enable `ssh.service`. Chosen mechanism recorded in the summary.
3. **Post-change verification of the actual listener** (`ss -tln`) before the
   module reports success. A configured-but-not-listening port is a failure, not
   a pass.

`audit-server.sh` already detects this condition (`audit-server.sh:236-241`);
this closes the gap on the producing side.

---

## 5. Remaining hardening additions

### `kernelmod` — module blacklist

Blacklist unused network, filesystem, and device modules: `dccp sctp rds tipc
cramfs freevxfs jffs2 hfs hfsplus udf`. Written as `install <mod> /bin/true`
plus `blacklist <mod>` in a single `/etc/modprobe.d/` file.

`usb-storage` and `firewire-core` are **opt-in** behind `--blacklist-removable`;
they break physical-server and rescue workflows.

Server script only. In a container the host owns module loading — reported per
§6.

### `pam` — su restriction and pwquality

- Restrict `su` to the `sudo` group via `pam_wheel`, passing `group=sudo`
  explicitly. The default group is `wheel`, which does not exist on
  Debian/Ubuntu; omitting the parameter makes `su` unusable for everyone.
- Configure `pwquality` (`libpam-pwquality` is already installed and currently
  unconfigured, so this is nearly free).
- **`pam_faillock` is opt-in behind `--faillock`.** On a key-only host with
  `PasswordAuthentication no`, a locked root password, and NOPASSWD sudo, it
  guards an attack path that is already closed, while adding an account-lockout
  failure mode whose recovery needs a working root session. When enabled:
  `deny=5`, `unlock_time=900`, `even_deny_root=no`, installed as a
  `/usr/share/pam-configs/` profile so `pam-auth-update` does not clobber it on
  upgrade. The summary prints the `faillock --reset --user <u>` recovery command.

The summary states plainly that pwquality governs password quality and therefore
does nothing on a key-only host — it matters only if password logins are added
later.

### `shm` — /dev/shm mount options

`harden-server.sh:462-464` adds an fstab entry for `/run/shm`. On modern systemd
`/dev/shm` is the real tmpfs and `/run/shm` is a symlink to it; that entry is at
best redundant and is widely reported as not taking effect. The audit would pass
a configuration that is not doing anything.

The module targets `/dev/shm` and removes the stale `/run/shm` line if present.

Constraint from review: this must not cost functionality.

- `nosuid,nodev` are applied unconditionally — no functional impact.
- `noexec` is applied by default but is the one option with real breakage
  potential (Chromium/headless browsers, some Docker workloads, PyTorch
  dataloaders using `/dev/shm` for IPC). It is skipped automatically when Docker
  is present or the `docker` module is selected, can be declined with
  `--shm-exec`, and the summary prints the one-line revert either way.
- `audit-server.sh` treats missing `noexec` as WARN, never FAIL — it is a
  judgement call, not a defect.

In a container the remount is best-effort; failure is reported, not fatal.

---

## 6. Container host neutrality

`harden-lxc.sh` currently hardcodes Proxmox in its summary — `pct set`,
`pct enter`, vzdump/PBS, "Proxmox firewall". Containers may equally be LXD,
Incus, plain LXC, or systemd-nspawn.

A `detect_container_host()` helper resolves one of `pve`, `lxd`, `incus`,
`nspawn`, `docker`, `lxc-generic`, `none`:

- `/.dockerenv` → `docker`
- `/dev/incus/sock` → `incus`
- `/dev/lxd/sock` → `lxd`
- `systemd-detect-virt --container` returning `systemd-nspawn` → `nspawn`
- otherwise, container-positive → `lxc-generic`

Proxmox has no reliable in-container signal, so `lxc-generic` is the honest
default rather than an assumption. `--host-type <pve|lxd|incus|nspawn|generic>`
overrides detection.

Host guidance is then looked up rather than hardcoded:

| | memory/swap | recovery shell | firewall | backup |
|---|---|---|---|---|
| `pve` | `pct set <ctid> --memory --swap` | `pct enter <ctid>` | Proxmox firewall: Datacenter/Node → CT → Firewall | vzdump / PBS |
| `lxd` | `lxc config set <n> limits.memory` | `lxc exec <n> -- /bin/sh` | host firewall / LXD proxy device | `lxc snapshot` / `lxc export` |
| `incus` | `incus config set <n> limits.memory` | `incus exec <n> -- /bin/sh` | host firewall | `incus snapshot` |
| `lxc-generic` | container config `lxc.cgroup2.memory.max` | `lxc-attach -n <n>` | host firewall | host-level backup |

Under `lxc-generic` the summary names the Proxmox and LXD/Incus equivalents
side by side rather than picking one.

The same helper and wording table go into `audit-server.sh`, which currently
keys its container guidance off `/etc/pve` existing on the *host* — correct for
a PVE node, but it says nothing about what kind of container it is running
inside. Existing PVE-host behaviour (accepting `rp_filter=2`, never proposing to
lock the root password) is unchanged.

Host-responsibility items reported in the LXC summary, worded per host type:
auditd, MAC, kernel-global sysctls, kernel module blacklisting, swap/memory,
time sync, backups.

---

## 7. audit-server.sh additions

Read-only by default; the existing `[auto]`/`[manual]` remediation classes and
the never-install rule are unchanged. New checks are classified conservatively —
anything touching sshd stays `[manual]`.

New checks:

- SSH algorithms from `sshd -T` (`kexalgorithms`, `ciphers`, `macs`,
  `hostkeyalgorithms`) against the `sshcrypto` set.
- Weak host keys present (DSA/ECDSA); RSA host key shorter than 3072 bits.
- `ssh.socket` active while `Port` disagrees with the effective listener —
  distinguishing "misconfigured" from the existing generic "nothing listening".
- Kernel module blacklist present and effective (`modprobe -n -v`).
- `pam_wheel` `su` restriction with `group=sudo`; pwquality configured.
  faillock is checked only when configured — absence is INFO, never FAIL, since
  it is opt-in.
- `/dev/shm` mount options; stale `/run/shm` fstab line flagged.

New optional scans, following the existing Lynis pattern — report when the tool
is absent, never install it:

- `--ssh-audit` — run `ssh-audit` against the local sshd, or `-P` against a
  built-in policy. Itemise findings like Lynis warnings.
- `--kernel-check` — run `kernel-hardening-checker -a`, summarise failures.
  Skipped in a container with a host-responsibility note.

Both are off by default so cron behaviour and runtime do not change.

### Consistency check

The desired state is now expressed in three places (server script, LXC script,
auditor) and single-file portability rules out a shared library. A
`tools/check-consistency.sh` extracts the pinned blocks — SSH algorithm lists,
sysctl keys and values, module blacklist, file permission table — from each
script and asserts they agree, failing with a diff. This is the guard that
replaces the abstraction we are deliberately not building.

---

## Testing

Per-platform burn-in on a throwaway instance, extending the existing README
procedure:

1. Ubuntu 24.04 VM (socket activation — the case the current scripts get wrong).
2. Debian 12 VM.
3. Debian/Ubuntu LXC under whichever host is available, plus `--host-type`
   overrides exercised for wording.
4. Alpine LXC for `harden-lxc.sh` POSIX compliance.

Per platform:

- `--dry-run` on a clean host, then for real; compare against the printed plan.
- Re-run the full script — no duplicate users, UFW rules, fstab lines, or
  sudoers entries.
- **Partial re-harden without credentials**: `--only ufw`, `--only auditd`,
  `--only sysctl,perms` each succeed with no `--user`/`--pubkey`.
- **Convergence on an existing account**: `--only user --user <existing>` with
  no `--pubkey` reports the existing key and changes nothing.
- **Lockout guard**: `--only ssh` with no `--user` on a host with no existing
  `AllowUsers` refuses and exits non-zero.
- `--only auditd` on a non-Debian systemd host succeeds (the `harden-auditd.sh`
  parity case).
- Key-only login on the new port verified from a second session; password auth
  refused; `sudo` works.
- `audit-server.sh` clean afterwards.

`shellcheck` on all bash; `dash -n` and `busybox ash -n` on `harden-lxc.sh`.
`tools/check-consistency.sh` in the same pass.

## Deferred work

Documented so the reasoning is not re-derived later.

**Kernel cmdline (GRUB) hardening.** The generic risk dominates: a typo in
`GRUB_CMDLINE_LINUX_DEFAULT` plus `update-grub` yields an unbootable host
needing console recovery, which on a VPS without console access is
unrecoverable. `init_on_alloc=1 init_on_free=1` cost ~1-3% (up to ~7% on
allocation-heavy loads) with no correctness risk; `slab_nomerge` costs tens of
MB; `randomize_kstack_offset=1` ~1%; `vsyscall=none` breaks only pre-2013-glibc
static binaries, i.e. ancient container images. `lockdown=confidentiality` is
the disqualifying one — it blocks unsigned module loading, `/dev/mem`, kexec,
hibernation and BPF kernel-memory access, which breaks DKMS modules including
NVIDIA, VirtualBox and ZFS, and can therefore break a Proxmox node outright.

**Mount hardening beyond /dev/shm.** `/tmp noexec` breaks vendor `curl | sh`
installers, some `pip` wheel builds, and older Java/Oracle installers.
`/proc hidepid=2` has high blast radius — non-root `ps` returns nothing, which
breaks monitoring agents (Netdata, Zabbix, Datadog) and `systemd --user`, and
historically broke `systemd-logind` on Ubuntu when the `gid=` escape hatch was
omitted. `/home`, `/var/log`, `/var/tmp` options require separate partitions;
the CIS-style layout konstruktoid assumes is absent on a typical single-root
cloud VM, so they cannot be applied without repartitioning.

## Risks

- **The module refactor is the risk.** Routing every mutation through `run()`
  while preserving behaviour exactly is where regressions hide. Mitigation:
  behaviour-preserving refactor first, features second, with the full-default
  path diffed against current output on a test host before any feature lands.
- **`ssh` and `sshcrypto` can cost remote access.** Both keep the existing
  validate-before-restart discipline, and `sshcrypto` additionally verifies the
  listener after restart.
- **Deleting `harden-auditd.sh`** breaks existing invocations. Mitigated by the
  README migration note and by the distro gate moving into modules, without
  which the replacement would be strictly less capable.
