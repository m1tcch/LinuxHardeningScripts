# Modular Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the hardening scripts into named modules so any subset can be re-run on a partially hardened host without supplying credentials that subset does not need, and add SSH crypto hardening, an Ubuntu socket-activation fix, and container-host-neutral guidance.

**Architecture:** Each script keeps its single-file portability — no shared library. Linear top-to-bottom steps become shell functions in a registry, with a `main()` at the bottom guarded by `HARDEN_SOURCE_ONLY` so tests can source the script and call functions directly. All mutation routes through `run()`/`write_file()` so `--dry-run` is a property of the wrapper, not of each module. Duplication across the three scripts is guarded by a marker-based consistency checker rather than an abstraction.

**Tech Stack:** bash (harden-server.sh, audit-server.sh), POSIX sh (harden-lxc.sh, tests, tools), shellcheck, dash/busybox-ash for POSIX verification. No test framework dependency — a ~50-line runner in `tests/`.

## Global Constraints

- **Single-file portability is non-negotiable.** No script may `source` another script at runtime. Each of `harden-server.sh`, `harden-lxc.sh`, `audit-server.sh` must run correctly when copied alone to a target host.
- **`harden-lxc.sh` is POSIX sh.** No arrays, no `[[`, no `local`, no `${var//x/y}`, no `+=`. Must pass `dash -n` and `busybox ash -n`.
- **`harden-server.sh` and `audit-server.sh` are bash**, targeting bash 5.0+ (Ubuntu 20.04 floor).
- **Backward compatibility is absolute.** Every invocation in the current README must produce current behaviour. `--crowdsec`, `--docker`, `--skip-lynis`, `--swap`, `--mac`, `--allow-port`, `--ssh-port`, `--user`, `--pubkey`, `--pubkey-file` all keep their exact meaning.
- **`--only` names the selected set exactly** and ignores the `--crowdsec`/`--docker` defaults.
- **Modules never mutate outside `run()` or `write_file()`.** This includes heredoc-to-file writes.
- **sshd is validated with `sshd -t` before any restart**, and after any restart affecting the port, the actual listener is verified with `ss -tln`.
- **The auditor never installs software.** Existing `is_install_cmd()` backstop stays; new checks respect it.
- **Target OS floor:** Debian 11/12, Ubuntu 20.04–24.04, Alpine (LXC only). OpenSSH 8.2+.
- **Commit messages carry no `Co-Authored-By` trailer.**
- Module execution order is fixed by `MODULES_ALL` and is independent of the order names are given on the command line.

---

## File Structure

| Path | Responsibility |
|---|---|
| `harden-server.sh` | *Modified.* Module registry, `main()`, 20 module functions, `run()`/`write_file()` |
| `harden-lxc.sh` | *Modified.* Same shape in POSIX sh, 13 modules, container-host detection |
| `audit-server.sh` | *Modified.* New checks, optional `--ssh-audit`/`--kernel-check`, host-neutral wording |
| `harden-auditd.sh` | *Deleted* in Task 9, absorbed into the `auditd` module |
| `tests/helpers.sh` | Assertion helpers and tally; sourced by every test file |
| `tests/run-tests.sh` | Runner — executes `tests/test-*.sh`, aggregates, exits non-zero on failure |
| `tests/test-modules.sh` | Module registry, selection, ordering, `--list-modules` (harden-server.sh) |
| `tests/test-modules-lxc.sh` | Same for `harden-lxc.sh`, plus POSIX-only constraints |
| `tests/test-credentials.sh` | Per-module credential and distro requirements |
| `tests/test-dryrun.sh` | `run()`/`write_file()` behaviour under `--dry-run` |
| `tests/test-container.sh` | `detect_container_host()` and host wording lookup |
| `tests/test-consistency.sh` | Wraps `tools/check-consistency.sh` |
| `tests/test-syntax.sh` | shellcheck + `dash -n` + `busybox ash -n` gates |
| `tools/check-consistency.sh` | Extracts `PINNED` blocks from all three scripts, asserts agreement |
| `README.md` | *Modified.* Module docs, migration note for `harden-auditd.sh` |

Tests run on the Windows dev box under Git Bash and on Linux. They cover argument parsing, module selection, requirement resolution, dry-run output, and consistency — everything reachable without root. System mutation is covered by the manual burn-in matrix in Task 19.

---

## Task 1: Test harness and sourcing guard

**Files:**
- Create: `tests/helpers.sh`, `tests/run-tests.sh`, `tests/test-syntax.sh`
- Modify: `harden-server.sh` (add guard at end)

**Interfaces:**
- Produces: `assert_eq`, `assert_contains`, `assert_not_contains`, `assert_rc`, `finish` (all in `tests/helpers.sh`); `$REPO_ROOT`; the `HARDEN_SOURCE_ONLY` contract — when set, sourcing a hardening script defines its functions and returns 0 without executing anything.

- [ ] **Step 1: Write the test runner**

Create `tests/run-tests.sh`:

```sh
#!/bin/sh
# Dependency-free test runner. Each tests/test-*.sh exits 0 on success.
set -u
REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
export REPO_ROOT

FILES=0
BAD=0
for t in "$REPO_ROOT"/tests/test-*.sh; do
    [ -e "$t" ] || continue
    FILES=$((FILES + 1))
    printf '\n=== %s\n' "$(basename "$t")"
    if sh "$t"; then :; else BAD=$((BAD + 1)); fi
done

printf '\n=========================================\n'
if [ "$BAD" -eq 0 ]; then
    printf ' all %d test file(s) passed\n' "$FILES"
    exit 0
fi
printf ' %d of %d test file(s) FAILED\n' "$BAD" "$FILES"
exit 1
```

- [ ] **Step 2: Write the assertion helpers**

Create `tests/helpers.sh`:

```sh
# shellcheck shell=sh
# Sourced by every tests/test-*.sh. Requires $REPO_ROOT.
: "${REPO_ROOT:?REPO_ROOT must be set — run via tests/run-tests.sh}"

_RUN=0
_FAIL=0

_pass() { printf '  ok     %s\n' "$1"; }
_fail() {
    _FAIL=$((_FAIL + 1))
    printf '  NOT OK %s\n' "$1"
    [ -n "${2:-}" ] && printf '         %s\n' "$2"
    return 0
}

assert_eq() {  # assert_eq <name> <expected> <actual>
    _RUN=$((_RUN + 1))
    if [ "$2" = "$3" ]; then _pass "$1"; else _fail "$1" "expected [$2] got [$3]"; fi
}

assert_contains() {  # assert_contains <name> <haystack> <needle>
    _RUN=$((_RUN + 1))
    case "$2" in
        *"$3"*) _pass "$1" ;;
        *)      _fail "$1" "output does not contain [$3]" ;;
    esac
}

assert_not_contains() {  # assert_not_contains <name> <haystack> <needle>
    _RUN=$((_RUN + 1))
    case "$2" in
        *"$3"*) _fail "$1" "output unexpectedly contains [$3]" ;;
        *)      _pass "$1" ;;
    esac
}

assert_rc() {  # assert_rc <name> <expected_rc> <actual_rc>
    _RUN=$((_RUN + 1))
    if [ "$2" -eq "$3" ]; then _pass "$1"; else _fail "$1" "expected rc $2 got $3"; fi
}

# Scratch directory per test file, removed on exit.
new_fixture() {
    FIXTURE=$(mktemp -d)
    # shellcheck disable=SC2064
    trap "rm -rf '$FIXTURE'" EXIT INT TERM
    export FIXTURE
}

finish() {
    printf '  --- %d assertion(s), %d failed\n' "$_RUN" "$_FAIL"
    [ "$_FAIL" -eq 0 ] || exit 1
    exit 0
}
```

- [ ] **Step 3: Write the failing syntax test**

Create `tests/test-syntax.sh`:

```sh
#!/bin/sh
set -u
. "$REPO_ROOT/tests/helpers.sh"

# harden-lxc.sh must be POSIX — dash and busybox ash both parse it.
if command -v dash >/dev/null 2>&1; then
    dash -n "$REPO_ROOT/harden-lxc.sh" 2>/dev/null
    assert_rc "harden-lxc.sh parses under dash" 0 $?
else
    printf '  skip   dash not installed\n'
fi

if command -v busybox >/dev/null 2>&1; then
    busybox ash -n "$REPO_ROOT/harden-lxc.sh" 2>/dev/null
    assert_rc "harden-lxc.sh parses under busybox ash" 0 $?
else
    printf '  skip   busybox not installed\n'
fi

for f in harden-server.sh audit-server.sh; do
    bash -n "$REPO_ROOT/$f" 2>/dev/null
    assert_rc "$f parses under bash" 0 $?
done

# Sourcing must define functions without executing anything.
OUT=$(HARDEN_SOURCE_ONLY=1 bash -c ". '$REPO_ROOT/harden-server.sh'; echo SOURCED-OK" 2>&1)
assert_rc "harden-server.sh sources cleanly" 0 $?
assert_contains "sourcing reaches the end" "$OUT" "SOURCED-OK"
assert_not_contains "sourcing runs no steps" "$OUT" "====="

if command -v shellcheck >/dev/null 2>&1; then
    for f in harden-server.sh audit-server.sh harden-lxc.sh tools/check-consistency.sh; do
        [ -e "$REPO_ROOT/$f" ] || continue
        shellcheck -S warning "$REPO_ROOT/$f" >/dev/null 2>&1
        assert_rc "shellcheck clean: $f" 0 $?
    done
else
    printf '  skip   shellcheck not installed\n'
fi

finish
```

- [ ] **Step 4: Run the test to verify it fails**

```bash
sh tests/run-tests.sh
```

Expected: FAIL. `harden-server.sh sources cleanly` fails — sourcing today runs the whole script, which calls `die "--user is required"` and exits.

- [ ] **Step 5: Add the sourcing guard**

At the very end of `harden-server.sh`, after all existing content, append:

```bash
# --------------------------------------------------------- source guard ------
# Tests source this file to call its functions directly. `return` only works in
# a sourced context, so fall through to exit if someone runs the script with
# the variable set by accident.
if [ -n "${HARDEN_SOURCE_ONLY:-}" ]; then
    return 0 2>/dev/null || exit 0
fi
```

This is temporary scaffolding: it sits at the bottom until Task 2 moves everything into `main()`, at which point the guard moves to just above the `main "$@"` call. It exists now so Task 1 has a green test to commit against.

Also move the two `exec`/`tee` logging lines and the argument validation so they do not run on source — for this task, the simplest correct change is to wrap lines 102–125 of `harden-server.sh` in a guard:

```bash
if [ -z "${HARDEN_SOURCE_ONLY:-}" ]; then
    # ... existing lines 102-125 unchanged (validation, exports, log setup) ...
fi
```

- [ ] **Step 6: Run the tests to verify they pass**

```bash
sh tests/run-tests.sh
```

Expected: PASS, with `skip` lines for any of dash/busybox/shellcheck not installed locally.

- [ ] **Step 7: Commit**

```bash
git add tests harden-server.sh
git commit -m "test: add dependency-free test runner and sourcing guard"
```

---

## Task 2: Extract harden-server.sh into module functions

Behaviour-preserving refactor. No flags change, no output changes. This is the highest-regression-risk task in the plan; it lands alone so it can be diffed in isolation.

**Files:**
- Modify: `harden-server.sh`
- Test: `tests/test-modules.sh`

**Interfaces:**
- Produces: `MODULES_ALL` (space-separated, execution order), `MODULES_DEFAULT_OFF`, `in_list()`, one `mod_<name>()` function per module, `main()`.
- Consumes: `HARDEN_SOURCE_ONLY` from Task 1.

- [ ] **Step 1: Write the failing test**

Create `tests/test-modules.sh`:

```sh
#!/bin/sh
set -u
. "$REPO_ROOT/tests/helpers.sh"

SRC="$REPO_ROOT/harden-server.sh"

# Every module named in the registry must have a mod_<name> function.
OUT=$(HARDEN_SOURCE_ONLY=1 bash -c '
    . "'"$SRC"'"
    for m in $MODULES_ALL; do
        if ! declare -F "mod_$m" >/dev/null; then echo "MISSING:$m"; fi
    done
    echo "REGISTRY:$MODULES_ALL"
    echo "OFF:$MODULES_DEFAULT_OFF"
' 2>&1)

assert_not_contains "every module has a mod_ function" "$OUT" "MISSING:"
assert_contains "registry lists ufw"      "$OUT" "ufw"
assert_contains "registry lists auditd"   "$OUT" "auditd"
assert_contains "registry lists sshcrypto" "$OUT" "sshcrypto"
assert_contains "crowdsec is default-off" "$OUT" "OFF:crowdsec docker"

# Execution order is fixed by the registry: ssh must precede sshcrypto,
# user must precede ssh, packages must precede everything that installs.
ORDER=$(printf '%s' "$OUT" | sed -n 's/^REGISTRY://p')
pos() { printf '%s' "$ORDER" | tr ' ' '\n' | grep -n "^$1\$" | cut -d: -f1; }
[ "$(pos user)" -lt "$(pos ssh)" ] && R=0 || R=1
assert_rc "user runs before ssh" 0 "$R"
[ "$(pos ssh)" -lt "$(pos sshcrypto)" ] && R=0 || R=1
assert_rc "ssh runs before sshcrypto" 0 "$R"
[ "$(pos packages)" -lt "$(pos ufw)" ] && R=0 || R=1
assert_rc "packages runs before ufw" 0 "$R"

finish
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
sh tests/run-tests.sh
```

Expected: FAIL — `MODULES_ALL: unbound variable`.

- [ ] **Step 3: Add the registry and list helper**

In `harden-server.sh`, in the config block (currently lines 59–69), add:

```bash
# Execution order. Selection never reorders this list — naming modules in a
# different order on the command line does not change the order they run in.
MODULES_ALL="update packages user ssh sshcrypto ufw fail2ban updates chrony \
swap mac auditd sysctl kernelmod pam shm perms crowdsec docker lynis"
MODULES_ALL=$(echo $MODULES_ALL)     # collapse the line-continuation whitespace
MODULES_DEFAULT_OFF="crowdsec docker"

in_list() {  # in_list <needle> <space-separated haystack>
    case " $2 " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}
```

- [ ] **Step 4: Convert each section into a module function**

Mechanical transformation. For each existing section, wrap its body in `mod_<name>() { ... }` and keep the `section "..."` call as the first line of the function so output is byte-identical. Exact mapping from current line numbers:

| Function | Current lines | Notes |
|---|---|---|
| `mod_update` | 127–133 | |
| `mod_packages` | 135–151 | |
| `mod_user` | 153–176 | |
| `mod_ssh` | 178–217 | |
| `mod_sshcrypto` | — | Empty stub `{ :; }`, filled in Task 8 |
| `mod_ufw` | 219–230 | |
| `mod_fail2ban` | 232–248 | |
| `mod_crowdsec` | 250–270 | Drop the `if [[ $INSTALL_CROWDSEC -eq 1 ]]` wrapper — selection now gates it |
| `mod_updates` | 272–285 | |
| `mod_chrony` | 287–298 | |
| `mod_swap` | 300–336 | |
| `mod_mac` | 338–367 | |
| `mod_auditd` | 369–419 | Replaced wholesale in Task 9 |
| `mod_sysctl` | 421–459 | **Only** the sysctl heredoc and `sysctl --system` |
| `mod_kernelmod` | — | Empty stub, filled in Task 10 |
| `mod_pam` | — | Empty stub, filled in Task 11 |
| `mod_shm` | 461–464 | The `/run/shm` fstab block, rewritten in Task 12 |
| `mod_perms` | 466–501 | login.defs edits + root lock (466–473) **and** the file-permission block (475–501) |
| `mod_docker` | 503–547 | Drop the `if [[ $INSTALL_DOCKER -eq 1 ]]` wrapper |
| `mod_lynis` | 549–561 | Drop the `if [[ $RUN_LYNIS -eq 1 ]]` wrapper |

Note the split of the old "sysctl & misc" section 421–473 across three modules: `sysctl` (424–459), `shm` (461–464), `perms` (466–473 plus 475–501). The `section` header text moves with the bulk of the content into `mod_sysctl`; `mod_shm` and `mod_perms` get their own `section` calls.

Variables set inside a module and read by the summary (`SWAP_CREATED`, `SELINUX_REBOOT_NEEDED`, `HARDENING_INDEX`) must be initialised at the top of the script, not only inside the module, so the summary works when the module is skipped:

```bash
SWAP_CREATED=""
SELINUX_REBOOT_NEEDED=0
HARDENING_INDEX=""
```

- [ ] **Step 5: Add `main()` and move the guard**

Replace the tail of the script with:

```bash
mod_summary() {
    # ... existing summary block, currently lines 563-597, unchanged ...
    :
}

main() {
    validate_args
    setup_logging
    log "harden-server.sh starting — args: user=$NEW_USER ssh_port=$SSH_PORT swap=$SWAP_MODE mac=$MAC_MODE crowdsec=$INSTALL_CROWDSEC docker=$INSTALL_DOCKER lynis=$RUN_LYNIS extra_ports=${EXTRA_PORTS[*]:-none}"
    log "full transcript: $LOG_FILE"
    for m in $SELECTED; do
        "mod_$m"
    done
    mod_summary
}

if [ -n "${HARDEN_SOURCE_ONLY:-}" ]; then
    return 0 2>/dev/null || exit 0
fi
main "$@"
```

`validate_args` and `setup_logging` are the guarded lines 102–125 from Task 1, now proper functions. Remove the Task 1 `if [ -z "${HARDEN_SOURCE_ONLY:-}" ]` wrapper — the guard above `main "$@"` replaces it.

For this task `SELECTED` is set unconditionally to preserve today's behaviour exactly:

```bash
SELECTED=""
for m in $MODULES_ALL; do
    in_list "$m" "$MODULES_DEFAULT_OFF" && continue
    SELECTED="$SELECTED $m"
done
[[ $INSTALL_CROWDSEC -eq 1 ]] && SELECTED="$SELECTED crowdsec"
[[ $INSTALL_DOCKER   -eq 1 ]] && SELECTED="$SELECTED docker"
[[ $RUN_LYNIS -eq 0 ]] && SELECTED="${SELECTED/ lynis/}"
```

This is throwaway — Task 3 replaces it with `select_modules()`. It exists so this task's deliverable is behaviour-identical and independently reviewable. Note `crowdsec`/`docker` appended here land out of registry order; Task 3 fixes that, and it does not matter for behaviour because they were last in the old script too.

- [ ] **Step 6: Run tests and verify behaviour is unchanged**

```bash
sh tests/run-tests.sh
```

Expected: PASS.

Then on a throwaway Ubuntu 24.04 VM, confirm the refactor changed nothing observable:

```bash
sudo git stash && sudo ./harden-server.sh --user t1 --pubkey-file /tmp/k.pub 2>&1 | tee /tmp/before.txt; sudo git stash pop
sudo ./harden-server.sh --user t1 --pubkey-file /tmp/k.pub 2>&1 | tee /tmp/after.txt
diff <(sed 's/^\[[^]]*\] //' /tmp/before.txt) <(sed 's/^\[[^]]*\] //' /tmp/after.txt)
```

Expected: no differences other than genuinely variable content (package versions, timings, Lynis index).

- [ ] **Step 7: Commit**

```bash
git add harden-server.sh tests/test-modules.sh
git commit -m "refactor: extract harden-server.sh steps into module functions"
```

---

## Task 3: Module selection flags

**Files:**
- Modify: `harden-server.sh`
- Test: `tests/test-modules.sh`

**Interfaces:**
- Consumes: `MODULES_ALL`, `MODULES_DEFAULT_OFF`, `in_list()` from Task 2.
- Produces: `select_modules()` setting `$SELECTED`; `validate_module_names()`; `list_modules()`; globals `ONLY`, `SKIP`, `OPT_IN`.

- [ ] **Step 1: Write the failing tests**

Append to `tests/test-modules.sh`, before `finish`:

```sh
sel() {  # sel <ONLY> <SKIP> <OPT_IN> -> prints SELECTED
    HARDEN_SOURCE_ONLY=1 bash -c '
        . "'"$SRC"'"
        ONLY="$1"; SKIP="$2"; OPT_IN="$3"
        select_modules && echo "$SELECTED"
    ' _ "$1" "$2" "$3" 2>&1
}

assert_eq "--only picks exactly those, in registry order" \
    "ufw auditd" "$(sel 'auditd,ufw' '' '')"

assert_eq "--only ignores default-off gating" \
    "crowdsec" "$(sel 'crowdsec' '' '')"

assert_not_contains "default set excludes crowdsec" "$(sel '' '' '')" "crowdsec"
assert_not_contains "default set excludes docker"   "$(sel '' '' '')" "docker"
assert_contains     "default set includes ufw"      "$(sel '' '' '')" "ufw"

assert_contains "--crowdsec opts the module in" "$(sel '' '' 'crowdsec')" "crowdsec"

assert_not_contains "--skip removes the module" "$(sel '' 'ufw,lynis' '')" "lynis"
assert_not_contains "--skip removes ufw"        "$(sel '' 'ufw,lynis' '')" "ufw"
assert_contains     "--skip keeps the rest"     "$(sel '' 'ufw,lynis' '')" "fail2ban"

OUT=$(sel 'ufw,nosuchmodule' '' ''); RC=$?
assert_rc       "unknown module name fails"          1 "$RC"
assert_contains "unknown module names the offender"  "$OUT" "nosuchmodule"
assert_contains "unknown module lists valid names"   "$OUT" "fail2ban"

OUT=$(HARDEN_SOURCE_ONLY=1 bash -c '. "'"$SRC"'"; ONLY=a; SKIP=b; select_modules' 2>&1); RC=$?
assert_rc       "--only with --skip is rejected" 1 "$RC"
assert_contains "…and says why" "$OUT" "mutually exclusive"

OUT=$(HARDEN_SOURCE_ONLY=1 bash -c '. "'"$SRC"'"; list_modules' 2>&1)
assert_contains "--list-modules shows a module"  "$OUT" "auditd"
assert_contains "--list-modules marks defaults"  "$OUT" "off"
```

- [ ] **Step 2: Run to verify it fails**

```bash
sh tests/run-tests.sh
```

Expected: FAIL — `select_modules: command not found`.

- [ ] **Step 3: Implement selection**

Add to `harden-server.sh` near the registry:

```bash
ONLY=""
SKIP=""
OPT_IN=""
SELECTED=""

validate_module_names() {  # validate_module_names <comma-separated>
    local bad="" m
    for m in ${1//,/ }; do
        in_list "$m" "$MODULES_ALL" || bad="$bad $m"
    done
    [[ -z "$bad" ]] && return 0
    echo "ERROR: unknown module(s):$bad" >&2
    echo "valid modules: $MODULES_ALL" >&2
    return 1
}

select_modules() {
    if [[ -n "$ONLY" && -n "$SKIP" ]]; then
        echo "ERROR: --only and --skip are mutually exclusive" >&2
        return 1
    fi
    local m
    SELECTED=""
    if [[ -n "$ONLY" ]]; then
        validate_module_names "$ONLY" || return 1
        for m in $MODULES_ALL; do
            in_list "$m" "${ONLY//,/ }" && SELECTED="$SELECTED $m"
        done
    else
        validate_module_names "$SKIP" || return 1
        for m in $MODULES_ALL; do
            in_list "$m" "${SKIP//,/ }" && continue
            if in_list "$m" "$MODULES_DEFAULT_OFF" && ! in_list "$m" "$OPT_IN"; then
                continue
            fi
            SELECTED="$SELECTED $m"
        done
    fi
    SELECTED="${SELECTED# }"
    [[ -n "$SELECTED" ]] || { echo "ERROR: no modules selected" >&2; return 1; }
    return 0
}

list_modules() {
    printf '%-12s %-8s %s\n' MODULE DEFAULT REQUIRES
    local m def req
    for m in $MODULES_ALL; do
        in_list "$m" "$MODULES_DEFAULT_OFF" && def=off || def=on
        req=""
        module_requires_apt "$m"        && req="$req apt"
        module_requires_user "$m"       && req="$req --user"
        module_requires_allowusers "$m" && req="$req allowusers"
        printf '%-12s %-8s %s\n' "$m" "$def" "${req# }"
    done
}
```

`list_modules` calls the three `module_requires_*` predicates defined in Task 4. Define them as stubs returning 1 now so this task is self-contained:

```bash
module_requires_apt()        { return 1; }
module_requires_user()       { return 1; }
module_requires_allowusers() { return 1; }
```

- [ ] **Step 4: Wire up the flags**

In the argument loop, add:

```bash
        --only)          ONLY="$2"; shift 2 ;;
        --skip)          SKIP="$2"; shift 2 ;;
        --list-modules)  LIST_MODULES=1; shift ;;
```

Declare `LIST_MODULES=0` with the other config. Map the legacy flags onto opt-in, keeping their existing variables so the summary and log line are unchanged:

```bash
        --crowdsec)    INSTALL_CROWDSEC=1; OPT_IN="$OPT_IN crowdsec"; shift ;;
        --docker)      INSTALL_DOCKER=1;   OPT_IN="$OPT_IN docker";   shift ;;
        --skip-lynis)  RUN_LYNIS=0;        SKIP="${SKIP:+$SKIP,}lynis"; shift ;;
```

Replace the throwaway `SELECTED` block from Task 2 with a call inside `main()`, and handle `--list-modules` before anything that needs root:

```bash
main() {
    if (( LIST_MODULES )); then list_modules; exit 0; fi
    select_modules || exit 2
    validate_args
    setup_logging
    log "harden-server.sh starting — modules: $SELECTED"
    log "full transcript: $LOG_FILE"
    for m in $SELECTED; do "mod_$m"; done
    mod_summary
}
```

Move `select_modules` before `validate_args` — Task 5 needs the selected set to decide which arguments are required.

- [ ] **Step 5: Fix `--help`**

`usage()` uses `grep '^#' "$0"`, which matches every comment in the file rather
than the header block. The shebang is printed as `!/usr/bin/env bash` (the
`# `-strip eats the `#` of `#!`), every `# ---- section ----` separator leaks in
as trailing garbage, and `head -60` truncates the real help mid-sentence.
`harden-lxc.sh:59` has the same bug with `head -45`; `audit-server.sh:70` uses a
fixed `sed -n '2,47p'` range that is correct today but truncates as soon as the
header grows.

Replace in all three scripts — stop at the first non-comment line instead of
guessing a line count, and exit 0, since asking for help is not an error:

```bash
usage() {
    # Print the contiguous comment header, skipping the shebang and stopping at
    # the first non-comment line so section separators do not leak in.
    awk 'NR==1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"
    exit 0
}
```

In `audit-server.sh` this replaces the inline `-h|--help` handler:

```bash
        -h|--help)  usage ;;
```

Add the new options to each script's comment header so they appear in `--help`:
`--only`, `--skip`, `--list-modules`, `--dry-run`.

- [ ] **Step 6: Test the help output**

Append to `tests/test-modules.sh` before `finish`:

```sh
for f in harden-server.sh harden-lxc.sh audit-server.sh; do
    H=$(sh "$REPO_ROOT/$f" --help 2>&1)
    assert_rc           "$f --help exits 0"           0 $?
    assert_not_contains "$f help has no shebang junk" "$H" "!/usr/bin/env"
    assert_not_contains "$f help has no separators"   "$H" "-----------"
    assert_contains     "$f help mentions --only"     "$H" -- "--only"
done
```

- [ ] **Step 7: Run tests**

```bash
sh tests/run-tests.sh
```

Expected: PASS.

- [ ] **Step 8: Verify by hand**

```bash
./harden-server.sh --list-modules
./harden-server.sh --help
```

Expected: 20 rows, `crowdsec` and `docker` marked `off`, everything else `on`, no root required. Help output is the header block alone — no `!/usr/bin/env bash` first line, no `------ config ---` trailer, not truncated.

- [ ] **Step 9: Commit**

```bash
git add harden-server.sh harden-lxc.sh audit-server.sh tests/test-modules.sh
git commit -m "feat: add --only/--skip/--list-modules and fix --help output"
```

---

## Task 4: Per-module requirements — credentials and distro

**Files:**
- Modify: `harden-server.sh`
- Test: `tests/test-credentials.sh`

**Interfaces:**
- Consumes: `$SELECTED` from Task 3.
- Produces: `module_requires_apt()`, `module_requires_user()`, `module_requires_allowusers()`, `need_pubkey_for_user()`, `resolve_allowusers()` (sets `$ALLOW_USERS`), rewritten `validate_args()`. `$SSHD_DROPIN` and `$PASSWD_DB` are overridable by environment for testing.

- [ ] **Step 1: Write the failing tests**

Create `tests/test-credentials.sh`:

```sh
#!/bin/sh
set -u
. "$REPO_ROOT/tests/helpers.sh"
new_fixture

SRC="$REPO_ROOT/harden-server.sh"

va() {  # va <SELECTED> <NEW_USER> <PUBKEY> -> runs validate_args
    HARDEN_SOURCE_ONLY=1 bash -c '
        . "'"$SRC"'"
        SELECTED="$1"; NEW_USER="$2"; PUBKEY="$3"
        SSHD_DROPIN="$4"
        validate_args
    ' _ "$1" "$2" "$3" "${4:-/nonexistent}" 2>&1
}

# Modules that need nothing must run with no credentials at all.
OUT=$(va "ufw auditd" "" ""); RC=$?
assert_rc "--only ufw,auditd needs no credentials" 0 "$RC"

OUT=$(va "sysctl perms shm pam" "" ""); RC=$?
assert_rc "sysctl/perms/shm/pam need no credentials" 0 "$RC"

# user module demands --user.
OUT=$(va "user" "" ""); RC=$?
assert_rc       "user module without --user fails" 2 "$RC"
assert_contains "…and says which module"  "$OUT" "user"

# user module with a brand new account demands a key.
OUT=$(va "user" "definitelynosuchuser" ""); RC=$?
assert_rc       "new account without a key fails" 2 "$RC"
assert_contains "…and mentions pubkey" "$OUT" "pubkey"

# ssh module refuses when it cannot resolve AllowUsers.
OUT=$(va "ssh" "" "" "/nonexistent"); RC=$?
assert_rc       "ssh with no --user and no drop-in refuses" 2 "$RC"
assert_contains "…and explains the lockout risk" "$OUT" "AllowUsers"

# ssh module reuses AllowUsers from an existing drop-in.
printf 'Port 2222\nAllowUsers olddeploy\n' > "$FIXTURE/99-hardening.conf"
OUT=$(HARDEN_SOURCE_ONLY=1 bash -c '
    . "'"$SRC"'"
    SELECTED="ssh"; NEW_USER=""; SSHD_DROPIN="'"$FIXTURE/99-hardening.conf"'"
    resolve_allowusers && echo "RESOLVED:$ALLOW_USERS"
' 2>&1)
assert_contains "ssh reuses the existing AllowUsers" "$OUT" "RESOLVED:olddeploy"

# --user always wins over the drop-in.
OUT=$(HARDEN_SOURCE_ONLY=1 bash -c '
    . "'"$SRC"'"
    NEW_USER="newdeploy"; SSHD_DROPIN="'"$FIXTURE/99-hardening.conf"'"
    resolve_allowusers && echo "RESOLVED:$ALLOW_USERS"
' 2>&1)
assert_contains "--user overrides the drop-in" "$OUT" "RESOLVED:newdeploy"

# need_pubkey_for_user against a fixture authorized_keys.
mkdir -p "$FIXTURE/home/.ssh"
printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFwlYeEwmYDI4APuk3yvTE50A5fwZdHF7tyeVtkoiHtj t\n' \
    > "$FIXTURE/home/.ssh/authorized_keys"
npk() {
    HARDEN_SOURCE_ONLY=1 bash -c '
        . "'"$SRC"'"
        need_pubkey_for_user "$1" "$2"
    ' _ "$1" "$2"
    echo $?
}
assert_eq "existing key means --pubkey optional" "1" "$(npk existinguser "$FIXTURE/home")"
assert_eq "no home means --pubkey required"      "0" "$(npk newuser "$FIXTURE/nope")"

: > "$FIXTURE/home/.ssh/empty_keys"
mkdir -p "$FIXTURE/emptyhome/.ssh"; : > "$FIXTURE/emptyhome/.ssh/authorized_keys"
assert_eq "empty authorized_keys means --pubkey required" "0" "$(npk u "$FIXTURE/emptyhome")"

mkdir -p "$FIXTURE/junkhome/.ssh"
echo '# just a comment' > "$FIXTURE/junkhome/.ssh/authorized_keys"
assert_eq "no valid key line means --pubkey required" "0" "$(npk u "$FIXTURE/junkhome")"

finish
```

- [ ] **Step 2: Run to verify it fails**

```bash
sh tests/run-tests.sh
```

Expected: FAIL — `need_pubkey_for_user: command not found`.

- [ ] **Step 3: Replace the requirement stubs**

In `harden-server.sh`, replace the Task 3 stubs:

```bash
# Modules needing apt. Everything else works on any systemd host — which is what
# makes `--only auditd` a complete replacement for the old harden-auditd.sh.
MODULES_NEED_APT="update packages ufw fail2ban updates chrony mac crowdsec docker lynis"

module_requires_apt()        { in_list "$1" "$MODULES_NEED_APT"; }
module_requires_user()       { in_list "$1" "user"; }
module_requires_allowusers() { in_list "$1" "ssh"; }
```

- [ ] **Step 4: Implement the credential predicates**

```bash
SSHD_DROPIN="${SSHD_DROPIN:-/etc/ssh/sshd_config.d/99-hardening.conf}"
ALLOW_USERS=""

# 0 = --pubkey must be supplied, 1 = an existing usable key was found.
# Second argument is the home directory; defaulted from passwd so tests can
# point it at a fixture.
need_pubkey_for_user() {  # need_pubkey_for_user <user> [home]
    local u="$1" home="${2:-}" ak
    if [[ -z "$home" ]]; then
        id "$u" >/dev/null 2>&1 || return 0
        home=$(getent passwd "$u" | cut -d: -f6)
    fi
    [[ -n "$home" && -d "$home" ]] || return 0
    ak="$home/.ssh/authorized_keys"
    [[ -s "$ak" ]] || return 0
    grep -qE '^(ssh-(rsa|ed25519)|ecdsa-sha2-[a-z0-9-]+)[[:space:]]+[A-Za-z0-9+/]+=*' "$ak" \
        || return 0
    return 1
}

# AllowUsers must never be guessed: --user, else whatever the current drop-in
# already restricts to, else refuse. Writing a drop-in with the wrong value —
# or with none — is how a hardening run costs someone their access.
resolve_allowusers() {
    if [[ -n "$NEW_USER" ]]; then
        ALLOW_USERS="$NEW_USER"
        return 0
    fi
    local existing
    existing=$(awk 'tolower($1)=="allowusers" { $1=""; sub(/^[[:space:]]+/,""); print; exit }' \
               "$SSHD_DROPIN" 2>/dev/null)
    if [[ -n "$existing" ]]; then
        ALLOW_USERS="$existing"
        return 0
    fi
    return 1
}
```

- [ ] **Step 5: Rewrite `validate_args`**

```bash
validate_args() {
    [[ $EUID -eq 0 ]] || { echo "ERROR: must run as root (sudo)" >&2; return 2; }

    local m need_apt=0
    for m in $SELECTED; do
        module_requires_apt "$m" && need_apt=1
    done
    if (( need_apt )); then
        command -v apt-get >/dev/null \
            || { echo "ERROR: selected modules need apt (Debian/Ubuntu)" >&2; return 2; }
        . /etc/os-release
        [[ "${ID:-}" =~ ^(debian|ubuntu)$ || "${ID_LIKE:-}" =~ debian ]] \
            || { echo "ERROR: unsupported distro: ${ID:-unknown} (Debian/Ubuntu only)" >&2; return 2; }
    fi

    for m in $SELECTED; do
        if module_requires_user "$m"; then
            [[ -n "$NEW_USER" ]] \
                || { echo "ERROR: module '$m' requires --user" >&2; return 2; }
            [[ "$NEW_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] \
                || { echo "ERROR: invalid username: $NEW_USER" >&2; return 2; }
            if [[ -z "$PUBKEY" ]] && need_pubkey_for_user "$NEW_USER"; then
                echo "ERROR: module '$m': user '$NEW_USER' has no usable key —" >&2
                echo "       --pubkey or --pubkey-file is required (prevents SSH lockout)" >&2
                return 2
            fi
        fi
        if module_requires_allowusers "$m"; then
            resolve_allowusers || {
                echo "ERROR: module '$m': cannot determine AllowUsers." >&2
                echo "       Pass --user <name>, or run against a host whose" >&2
                echo "       $SSHD_DROPIN already sets AllowUsers." >&2
                echo "       Refusing to write an sshd drop-in that could lock you out." >&2
                return 2
            }
        fi
    done

    if [[ -n "$PUBKEY" ]]; then
        echo "$PUBKEY" | grep -qE '^(ssh-(rsa|ed25519)|ecdsa-sha2) ' \
            || { echo "ERROR: supplied key does not look like an OpenSSH public key" >&2; return 2; }
    fi
    [[ "$SWAP_MODE" =~ ^(auto|off|[0-9]+[MG])$ ]] \
        || { echo "ERROR: invalid --swap value: $SWAP_MODE" >&2; return 2; }
    [[ "$MAC_MODE" =~ ^(apparmor|selinux|off)$ ]] \
        || { echo "ERROR: invalid --mac value: $MAC_MODE" >&2; return 2; }
    return 0
}
```

In `main()`, `validate_args || exit 2`.

- [ ] **Step 6: Make `mod_user` and `mod_ssh` honour the new rules**

In `mod_user`, replace the unconditional key append with:

```bash
    if [[ -n "$PUBKEY" ]]; then
        grep -qxF "$PUBKEY" "$AUTH_KEYS" || echo "$PUBKEY" >> "$AUTH_KEYS"
    else
        log "no --pubkey given; keeping the $(grep -cE '^(ssh|ecdsa)' "$AUTH_KEYS") existing key(s):"
        ssh-keygen -lf "$AUTH_KEYS" 2>/dev/null | sed 's/^/    /' || true
    fi
```

In `mod_ssh`, replace the hardcoded `AllowUsers $NEW_USER` in the heredoc with `AllowUsers $ALLOW_USERS`.

- [ ] **Step 7: Run tests**

```bash
sh tests/run-tests.sh
```

Expected: PASS.

- [ ] **Step 8: Commit**

```bash
git add harden-server.sh tests/test-credentials.sh
git commit -m "feat: move credential and distro requirements into modules"
```

---

## Task 5: run() / write_file() and --dry-run

**Files:**
- Modify: `harden-server.sh`
- Test: `tests/test-dryrun.sh`

**Interfaces:**
- Produces: `run()`, `write_file()`, `$DRY_RUN`.
- Consumes: nothing new.

- [ ] **Step 1: Write the failing tests**

Create `tests/test-dryrun.sh`:

```sh
#!/bin/sh
set -u
. "$REPO_ROOT/tests/helpers.sh"
new_fixture

SRC="$REPO_ROOT/harden-server.sh"

# run() executes normally and reports the command.
OUT=$(HARDEN_SOURCE_ONLY=1 bash -c '
    . "'"$SRC"'"
    DRY_RUN=0
    run touch "'"$FIXTURE"'/made-it"
' 2>&1)
assert_rc "run() succeeds" 0 $?
[ -f "$FIXTURE/made-it" ] && R=0 || R=1
assert_rc "run() actually executes" 0 "$R"

# Under --dry-run nothing happens and the command is printed.
OUT=$(HARDEN_SOURCE_ONLY=1 bash -c '
    . "'"$SRC"'"
    DRY_RUN=1
    run touch "'"$FIXTURE"'/must-not-exist"
' 2>&1)
[ -f "$FIXTURE/must-not-exist" ] && R=1 || R=0
assert_rc       "dry-run creates nothing" 0 "$R"
assert_contains "dry-run prints the command" "$OUT" "touch"
assert_contains "dry-run is labelled"        "$OUT" "would run"

# write_file() writes for real when not dry.
OUT=$(HARDEN_SOURCE_ONLY=1 bash -c '
    . "'"$SRC"'"
    DRY_RUN=0
    write_file "'"$FIXTURE"'/conf" 600 <<EOF
hello
EOF
' 2>&1)
assert_eq "write_file writes content" "hello" "$(cat "$FIXTURE/conf" 2>/dev/null)"
assert_eq "write_file sets the mode"  "600"   "$(stat -c '%a' "$FIXTURE/conf" 2>/dev/null)"

# write_file() under dry-run prints a diff and writes nothing.
OUT=$(HARDEN_SOURCE_ONLY=1 bash -c '
    . "'"$SRC"'"
    DRY_RUN=1
    write_file "'"$FIXTURE"'/conf" 600 <<EOF
goodbye
EOF
' 2>&1)
assert_eq       "dry-run leaves the file alone" "hello" "$(cat "$FIXTURE/conf")"
assert_contains "dry-run shows the new content" "$OUT" "goodbye"
assert_contains "dry-run names the file"        "$OUT" "$FIXTURE/conf"

# A brand-new file under dry-run is reported as a creation.
OUT=$(HARDEN_SOURCE_ONLY=1 bash -c '
    . "'"$SRC"'"
    DRY_RUN=1
    write_file "'"$FIXTURE"'/brand-new" 644 <<EOF
x
EOF
' 2>&1)
[ -f "$FIXTURE/brand-new" ] && R=1 || R=0
assert_rc       "dry-run does not create the file" 0 "$R"
assert_contains "dry-run marks it as new"          "$OUT" "would create"

finish
```

- [ ] **Step 2: Run to verify it fails**

```bash
sh tests/run-tests.sh
```

Expected: FAIL — `run: command not found`.

- [ ] **Step 3: Implement the wrappers**

```bash
DRY_RUN=0

# Every mutating command goes through run(). Nothing outside run() and
# write_file() may change the system — that is what makes --dry-run honest
# rather than approximate.
run() {
    if (( DRY_RUN )); then
        printf '  would run: %s\n' "$*"
        return 0
    fi
    "$@"
}

# write_file <path> <mode> — content on stdin.
write_file() {
    local path="$1" mode="$2" tmp
    tmp=$(mktemp)
    cat > "$tmp"
    if (( DRY_RUN )); then
        if [[ -e "$path" ]]; then
            if cmp -s "$tmp" "$path"; then
                printf '  would leave unchanged: %s\n' "$path"
            else
                printf '  would rewrite: %s (mode %s)\n' "$path" "$mode"
                diff -u "$path" "$tmp" | sed 's/^/      /' || true
            fi
        else
            printf '  would create: %s (mode %s)\n' "$path" "$mode"
            sed 's/^/      | /' "$tmp"
        fi
        rm -f "$tmp"
        return 0
    fi
    install -m "$mode" "$tmp" "$path"
    rm -f "$tmp"
}
```

- [ ] **Step 4: Route every module through the wrappers**

Convert each `mod_*` function so that all mutation goes through `run`/`write_file`. Concretely, in every module:

- `cat > /path <<EOF ... EOF` becomes `write_file /path <mode> <<EOF ... EOF`. This also removes the separate `chmod` calls that follow several of the current heredocs.
- `apt-get`, `systemctl`, `ufw`, `usermod`, `adduser`, `chmod`, `chown`, `install`, `sed -i`, `swapon`, `mkswap`, `passwd`, `augenrules`, `sysctl --system`, `ssh-keygen` calls get a `run ` prefix.
- Read-only commands (`grep`, `stat`, `id`, `getent`, `command -v`, `aa-status`, `chronyc tracking`) are left alone.
- Pipelines and redirections cannot be passed to `run` directly. Wrap them:
  `run bash -c 'grep -qE "^/swapfile\s" /etc/fstab || echo "/swapfile none swap sw 0 0" >> /etc/fstab'`

Modules whose whole purpose is a long-running external command (`mod_lynis`, the `docker-bench-security` invocation in `mod_docker`) skip under dry-run explicitly:

```bash
    if (( DRY_RUN )); then
        log "  would run: lynis audit system --quick"
        return 0
    fi
```

- [ ] **Step 5: Wire the flag**

```bash
        --dry-run)  DRY_RUN=1; shift ;;
```

In `main()`, after `select_modules`:

```bash
    if (( DRY_RUN )); then
        log "DRY RUN — no changes will be made"
    fi
```

Under dry-run, `setup_logging` must not `chmod 600` a log file it is only pretending to write; guard the whole function body with `(( DRY_RUN )) && return 0`.

- [ ] **Step 6: Run tests**

```bash
sh tests/run-tests.sh
```

Expected: PASS.

- [ ] **Step 7: Verify on a VM**

```bash
sudo ./harden-server.sh --user deploy --pubkey-file /tmp/k.pub --dry-run
sudo ./harden-server.sh --only ufw,sysctl --dry-run
```

Expected: a full plan, and `git status` on the VM plus `ufw status` unchanged. Confirm no file under `/etc` has a new mtime:

```bash
sudo find /etc -newermt '-2 minutes' -type f
```

Expected: no output.

- [ ] **Step 8: Commit**

```bash
git add harden-server.sh tests/test-dryrun.sh
git commit -m "feat: add --dry-run via run()/write_file() wrappers"
```

---

## Task 6: Ubuntu socket-activation fix

**Files:**
- Modify: `harden-server.sh` (`mod_ssh`)
- Test: `tests/test-modules.sh`

**Interfaces:**
- Produces: `ssh_socket_active()`, `verify_ssh_listener()`, `$SSH_ACTIVATION` (`socket` or `service`, reported in the summary).

- [ ] **Step 1: Write the failing test**

Append to `tests/test-modules.sh` before `finish`:

```sh
# The functions must exist and verify_ssh_listener must fail closed on a port
# nothing is bound to.
OUT=$(HARDEN_SOURCE_ONLY=1 bash -c '
    . "'"$SRC"'"
    declare -F ssh_socket_active   >/dev/null || echo "MISSING:ssh_socket_active"
    declare -F verify_ssh_listener >/dev/null || echo "MISSING:verify_ssh_listener"
    verify_ssh_listener 59999 && echo "BAD:passed-on-dead-port"
' 2>&1)
assert_not_contains "socket-activation helpers exist" "$OUT" "MISSING:"
assert_not_contains "listener check fails closed"     "$OUT" "BAD:"

# The sshd drop-in must not be the only thing consulted for the port.
assert_contains "mod_ssh verifies the real listener" \
    "$(sed -n '/^mod_ssh()/,/^}/p' "$SRC")" "verify_ssh_listener"
```

- [ ] **Step 2: Run to verify it fails**

```bash
sh tests/run-tests.sh
```

Expected: FAIL — `MISSING:ssh_socket_active`.

- [ ] **Step 3: Implement the helpers**

```bash
SSH_ACTIVATION="service"

# Ubuntu 22.10+ (incl. 24.04 LTS) socket-activates sshd. ssh.socket owns the
# listening port and the Port directive in sshd_config is ignored — so writing
# Port 2222 and restarting ssh reports success while the host still listens on
# 22 with the hardening only half-applied.
ssh_socket_active() {
    systemctl cat ssh.socket >/dev/null 2>&1 || return 1
    systemctl is-enabled ssh.socket >/dev/null 2>&1 \
        || systemctl is-active ssh.socket >/dev/null 2>&1
}

verify_ssh_listener() {  # verify_ssh_listener <port>
    local port="$1" i
    for i in 1 2 3 4 5; do
        ss -tln 2>/dev/null | grep -qE "[:.]${port}[[:space:]]" && return 0
        sleep 1
    done
    return 1
}
```

- [ ] **Step 4: Handle the socket in `mod_ssh`**

After writing the drop-in and before the restart, insert:

```bash
    if ssh_socket_active; then
        SSH_ACTIVATION="socket"
        log "ssh.socket is active — the Port directive alone would be ignored"
        run install -d -m 755 /etc/systemd/system/ssh.socket.d
        write_file /etc/systemd/system/ssh.socket.d/10-hardening.conf 644 <<EOF
# Managed by harden-server.sh — ssh.socket owns the listening port on
# Ubuntu 22.10+, so Port in sshd_config.d is not enough on its own.
[Socket]
ListenStream=
ListenStream=$SSH_PORT
EOF
        run systemctl daemon-reload
    fi
```

Then replace the restart with an activation-aware one:

```bash
    run sshd -t || die "sshd config validation failed — NOT restarting sshd"
    if [[ "$SSH_ACTIVATION" == "socket" ]]; then
        run systemctl restart ssh.socket
        run systemctl restart ssh.service 2>/dev/null || true
    else
        run systemctl restart ssh 2>/dev/null || run systemctl restart sshd
    fi

    if (( ! DRY_RUN )); then
        if verify_ssh_listener "$SSH_PORT"; then
            log "verified: sshd is listening on port $SSH_PORT (activation: $SSH_ACTIVATION)"
        else
            log "ERROR: nothing is listening on port $SSH_PORT after restart."
            log "       Do NOT close this session. Investigate:"
            log "         systemctl status ssh ssh.socket --no-pager -l"
            log "         ss -tlnp | grep sshd"
            die "sshd did not bind port $SSH_PORT"
        fi
    fi
```

Add the activation mode to the summary line for SSH.

- [ ] **Step 5: Run tests**

```bash
sh tests/run-tests.sh
```

Expected: PASS.

- [ ] **Step 6: Verify on Ubuntu 24.04**

This is the case the current scripts get wrong, so test it explicitly on a 24.04 VM:

```bash
sudo ./harden-server.sh --only ssh --user deploy --ssh-port 2222
sudo ss -tlnp | grep sshd
```

Expected: bound on 2222 and **not** on 22. Then confirm from a second terminal that `ssh -p 2222 deploy@host` works before closing the first.

- [ ] **Step 7: Commit**

```bash
git add harden-server.sh tests/test-modules.sh
git commit -m "fix: handle socket-activated sshd on Ubuntu 22.10+"
```

---

## Task 7: sshcrypto module

**Files:**
- Modify: `harden-server.sh` (`mod_sshcrypto`)
- Test: `tests/test-consistency.sh` (created in Task 16 — for now assert the marker block exists in `tests/test-modules.sh`)

**Interfaces:**
- Produces: `mod_sshcrypto`, and the `PINNED: ssh-algorithms` marker block consumed by `tools/check-consistency.sh` in Task 16.

- [ ] **Step 1: Write the failing test**

Append to `tests/test-modules.sh` before `finish`:

```sh
BLOCK=$(sed -n '/>>> PINNED: ssh-algorithms/,/<<< PINNED: ssh-algorithms/p' "$SRC")
assert_contains "pinned ssh-algorithms block exists" "$BLOCK" "KexAlgorithms"
assert_contains "kex set is curve25519-first" "$BLOCK" "curve25519-sha256"
assert_contains "ciphers are AEAD"            "$BLOCK" "chacha20-poly1305@openssh.com"
assert_contains "macs are encrypt-then-mac"   "$BLOCK" "hmac-sha2-512-etm@openssh.com"
assert_not_contains "no CBC ciphers"          "$BLOCK" "cbc"
assert_not_contains "no SHA-1 kex"            "$BLOCK" "sha1"
assert_not_contains "no non-ETM macs offered" "$BLOCK" "hmac-sha2-512,"

MOD=$(sed -n '/^mod_sshcrypto()/,/^}/p' "$SRC")
assert_contains "weak host keys are removed"  "$MOD" "ssh_host_ecdsa_key"
assert_contains "moduli are filtered"         "$MOD" "moduli"
assert_contains "config is validated"         "$MOD" "sshd -t"
```

- [ ] **Step 2: Run to verify it fails**

```bash
sh tests/run-tests.sh
```

Expected: FAIL — the pinned block does not exist.

- [ ] **Step 3: Implement the module**

```bash
mod_sshcrypto() {
    section "Hardening SSH cryptography"

    # >>> PINNED: ssh-algorithms
    # Aligned with the ssh-audit hardening guides. Every algorithm here exists
    # in OpenSSH 8.2+ (the Ubuntu 20.04 / Debian 11 floor). sshd -t below is the
    # backstop if a target ships something older.
    SSH_KEX="sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256"
    SSH_CIPHERS="chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr"
    SSH_MACS="hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com"
    SSH_HOSTKEYALGOS="ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256,rsa-sha2-256-cert-v01@openssh.com"
    # <<< PINNED: ssh-algorithms

    write_file /etc/ssh/sshd_config.d/98-crypto.conf 600 <<EOF
# Managed by harden-server.sh (sshcrypto module)
KexAlgorithms $SSH_KEX
Ciphers $SSH_CIPHERS
MACs $SSH_MACS
HostKeyAlgorithms $SSH_HOSTKEYALGOS
PubkeyAcceptedAlgorithms $SSH_HOSTKEYALGOS

HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key
EOF

    # DSA is broken and ECDSA depends on NIST curves; keep Ed25519 + RSA.
    local k
    for k in ssh_host_dsa_key ssh_host_ecdsa_key; do
        if [[ -e "/etc/ssh/$k" ]]; then
            log "removing weak host key: $k"
            run rm -f "/etc/ssh/$k" "/etc/ssh/$k.pub"
        fi
    done

    # An RSA host key below 3072 bits weakens the whole handshake.
    if [[ -e /etc/ssh/ssh_host_rsa_key.pub ]]; then
        local bits
        bits=$(ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub 2>/dev/null | awk '{print $1}')
        if [[ -n "$bits" ]] && (( bits < 3072 )); then
            log "RSA host key is ${bits} bits — regenerating at 4096"
            run rm -f /etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_rsa_key.pub
            run ssh-keygen -q -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key -N ''
        fi
    fi
    [[ -e /etc/ssh/ssh_host_ed25519_key ]] \
        || run ssh-keygen -q -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N ''

    # Small DH moduli undermine group-exchange. Filter, but never install an
    # empty file — that breaks diffie-hellman-group-exchange outright.
    if [[ -s /etc/ssh/moduli ]]; then
        local tmp
        tmp=$(mktemp)
        awk '$1 ~ /^#/ || $5 >= 3071' /etc/ssh/moduli > "$tmp"
        if [[ -s "$tmp" ]] && grep -qvE '^#' "$tmp"; then
            if cmp -s "$tmp" /etc/ssh/moduli; then
                log "moduli already >= 3072 bits"
            else
                log "filtering /etc/ssh/moduli to >= 3072-bit groups"
                run install -m 644 "$tmp" /etc/ssh/moduli
            fi
        else
            log "WARNING: moduli filter would empty the file — leaving it alone"
        fi
        rm -f "$tmp"
    fi

    run sshd -t || die "sshd config validation failed after crypto hardening — NOT restarting"
    if [[ "$SSH_ACTIVATION" == "socket" ]]; then
        run systemctl restart ssh.socket
        run systemctl restart ssh.service 2>/dev/null || true
    else
        run systemctl restart ssh 2>/dev/null || run systemctl restart sshd
    fi
    if (( ! DRY_RUN )); then
        verify_ssh_listener "$SSH_PORT" \
            || die "sshd did not bind port $SSH_PORT after crypto hardening"
    fi
    log "SSH crypto hardened — verify with: ssh-audit localhost -p $SSH_PORT"
}
```

Note the drop-in is numbered `98-` so it is read before `99-hardening.conf`; sshd keeps the first value it sees for each keyword, and these keywords are set nowhere else, so ordering is not load-bearing — but the low number keeps it consistent with the precedence rule documented in the auditor.

- [ ] **Step 4: Run tests**

```bash
sh tests/run-tests.sh
```

Expected: PASS.

- [ ] **Step 5: Verify against ssh-audit on a VM**

```bash
sudo ./harden-server.sh --only ssh,sshcrypto --user deploy --ssh-port 2222
pip3 install --user ssh-audit
ssh-audit localhost -p 2222
```

Expected: no `fail` findings. Re-run `--only sshcrypto` and confirm it is a clean no-op (moduli already filtered, keys already correct).

- [ ] **Step 6: Commit**

```bash
git add harden-server.sh tests/test-modules.sh
git commit -m "feat: add sshcrypto module with algorithm, host key and moduli hardening"
```

---

## Task 8: auditd module — absorb harden-auditd.sh

**Files:**
- Modify: `harden-server.sh` (`mod_auditd`)
- Delete: `harden-auditd.sh`
- Test: `tests/test-modules.sh`

**Interfaces:**
- Produces: `mod_auditd` with `--quiet-rules`, `--immutable`, `--no-conf`, `--revert`, `--no-install`; the `PINNED: auditd-rules` marker block.

- [ ] **Step 1: Write the failing test**

Append to `tests/test-modules.sh` before `finish`:

```sh
MOD=$(sed -n '/^mod_auditd()/,/^}/p' "$SRC")
assert_contains "auditd verifies rules are LOADED"    "$MOD" "auditctl -l"
assert_contains "auditd has the auditctl -R fallback" "$MOD" "auditctl -R"
assert_contains "auditd prunes missing paths"         "$MOD" "prune"
assert_contains "auditd supports --revert"            "$MOD" "AUDITD_REVERT"
assert_contains "auditd uses modern rule syntax"      "$MOD" "always,exit"

# The old standalone script must be gone, and its flags must survive.
[ -e "$REPO_ROOT/harden-auditd.sh" ] && R=1 || R=0
assert_rc "harden-auditd.sh is deleted" 0 "$R"
for f in quiet-rules immutable no-conf revert; do
    assert_contains "flag --$f survives" "$(cat "$SRC")" -- "--$f"
done
```

- [ ] **Step 2: Run to verify it fails**

```bash
sh tests/run-tests.sh
```

Expected: FAIL — `harden-auditd.sh is deleted` fails and the `mod_auditd` assertions fail.

- [ ] **Step 3: Port the logic**

Read `harden-auditd.sh` in full and move its ruleset generation, path pruning, load verification, and `auditd.conf` retention handling into `mod_auditd`. Wrap the ruleset in markers:

```bash
    # >>> PINNED: auditd-rules
    # ... the full ruleset from harden-auditd.sh, modern -a always,exit syntax ...
    # <<< PINNED: auditd-rules
```

The three behaviours that must survive intact, because they are the reason the standalone script existed:

1. **Load verification.** After `augenrules --load`, check `auditctl -l | wc -l`. `augenrules` only reloads when its generated output differs from `/etc/audit/audit.rules`, so on a stock Debian box it prints "No change", exits 0, and leaves zero rules active. On a zero count, fall back to `auditctl -R "$RULES_FILE"`.
2. **Path pruning.** A rule naming a path the host lacks is rejected by the kernel and aborts the remainder of the file. Filter those rules out and report which were dropped.
3. **Modern syntax.** `-a always,exit -F path=… -F perm=… -F key=…` rather than `-w`, which auditd 3.1+ warns about once per rule.

Add the flags to the argument loop:

```bash
        --quiet-rules) AUDITD_QUIET=1; shift ;;
        --immutable)   AUDITD_IMMUTABLE=1; shift ;;
        --no-conf)     AUDITD_NO_CONF=1; shift ;;
        --revert)      AUDITD_REVERT=1; shift ;;
        --no-install)  NO_INSTALL=1; shift ;;
```

with defaults `AUDITD_QUIET=0 AUDITD_IMMUTABLE=0 AUDITD_NO_CONF=0 AUDITD_REVERT=0 NO_INSTALL=0`.

`--revert` is only meaningful with the auditd module; reject the combination early in `validate_args`:

```bash
    if (( AUDITD_REVERT )) && ! in_list auditd "$SELECTED"; then
        echo "ERROR: --revert applies to the auditd module; use --only auditd --revert" >&2
        return 2
    fi
```

The module installs auditd when absent unless `--no-install` is given — a superset of the old script, which never installed:

```bash
    if ! command -v auditctl >/dev/null; then
        if (( NO_INSTALL )); then
            log "auditd is not installed and --no-install was given — skipping"
            return 0
        fi
        command -v apt-get >/dev/null \
            || { log "auditd is not installed and this host has no apt — skipping"; return 0; }
        run apt-get install -y auditd audispd-plugins
    fi
```

Delete the old inline ruleset entirely. Then:

```bash
git rm harden-auditd.sh
```

- [ ] **Step 4: Run tests**

```bash
sh tests/run-tests.sh
```

Expected: PASS.

- [ ] **Step 5: Verify parity on a VM**

The point of this task is that the replacement is not a downgrade. On a Debian 12 VM:

```bash
sudo ./harden-server.sh --only auditd
sudo auditctl -l | wc -l
```

Expected: non-zero — this is the `augenrules` "No change" trap, and a zero here is the regression this task exists to prevent.

```bash
sudo ./harden-server.sh --only auditd --revert
sudo auditctl -l | wc -l          # expect 0 or "No rules"
sudo ./harden-server.sh --only auditd --quiet-rules --dry-run
```

Then the distro-gate case that makes the deletion lossless — on a non-Debian systemd host (Fedora/Rocky):

```bash
sudo ./harden-server.sh --only auditd --no-install
```

Expected: runs and loads rules rather than exiting with "unsupported distro".

- [ ] **Step 6: Commit**

```bash
git add -A harden-server.sh tests/test-modules.sh
git commit -m "refactor: absorb harden-auditd.sh into the auditd module"
```

---

## Task 9: kernelmod, pam and shm modules

**Files:**
- Modify: `harden-server.sh`
- Test: `tests/test-modules.sh`

**Interfaces:**
- Produces: `mod_kernelmod`, `mod_pam`, `mod_shm`; the `PINNED: kernel-modules` block; flags `--blacklist-removable`, `--faillock`, `--shm-exec`.

- [ ] **Step 1: Write the failing tests**

Append to `tests/test-modules.sh` before `finish`:

```sh
BLK=$(sed -n '/>>> PINNED: kernel-modules/,/<<< PINNED: kernel-modules/p' "$SRC")
for m in dccp sctp rds tipc cramfs freevxfs jffs2 hfs hfsplus udf; do
    assert_contains "blacklists $m" "$BLK" "$m"
done
assert_not_contains "usb-storage is NOT blacklisted by default" "$BLK" "usb-storage"

MOD=$(sed -n '/^mod_kernelmod()/,/^}/p' "$SRC")
assert_contains "removable blacklist is opt-in" "$MOD" "BLACKLIST_REMOVABLE"

PAM=$(sed -n '/^mod_pam()/,/^}/p' "$SRC")
assert_contains "su restriction passes group=sudo explicitly" "$PAM" "group=sudo"
assert_contains "faillock is gated"      "$PAM" "USE_FAILLOCK"
assert_contains "faillock does not lock root" "$PAM" "even_deny_root = no"
assert_contains "faillock prints recovery"    "$PAM" "faillock --reset"
assert_contains "pwquality honesty note"      "$PAM" "key-only"

SHM=$(sed -n '/^mod_shm()/,/^}/p' "$SRC")
assert_contains "shm targets /dev/shm"        "$SHM" "/dev/shm"
assert_contains "stale /run/shm line removed" "$SHM" "/run/shm"
assert_contains "noexec skipped when docker present" "$SHM" "SHM_EXEC"
```

- [ ] **Step 2: Run to verify it fails**

```bash
sh tests/run-tests.sh
```

Expected: FAIL — the pinned kernel-modules block does not exist.

- [ ] **Step 3: Implement mod_kernelmod**

```bash
BLACKLIST_REMOVABLE=0

mod_kernelmod() {
    section "Blacklisting unused kernel modules"
    if (( IS_CONTAINER )); then
        log "container detected — module loading is the host's responsibility, skipping"
        return 0
    fi

    # >>> PINNED: kernel-modules
    # Uncommon network protocols and filesystems: pure attack surface on a
    # server, and each has a history of kernel CVEs.
    KMODS_NET="dccp sctp rds tipc"
    KMODS_FS="cramfs freevxfs jffs2 hfs hfsplus udf"
    # <<< PINNED: kernel-modules

    # Deliberately NOT in the default set: blacklisting these breaks USB rescue
    # media and physical-server workflows, which is a bad trade on a box you may
    # need to recover at the console.
    KMODS_REMOVABLE="usb-storage firewire-core firewire-ohci"

    local mods="$KMODS_NET $KMODS_FS" m body=""
    (( BLACKLIST_REMOVABLE )) && mods="$mods $KMODS_REMOVABLE"

    for m in $mods; do
        body="${body}install $m /bin/true"$'\n'"blacklist $m"$'\n'
    done

    write_file /etc/modprobe.d/99-hardening-blacklist.conf 644 <<EOF
# Managed by harden-server.sh (kernelmod module)
# 'install ... /bin/true' blocks modprobe; 'blacklist' stops autoload.
$body
EOF
    log "blacklisted: $mods"
    (( BLACKLIST_REMOVABLE )) \
        || log "removable-media modules left loadable (enable with --blacklist-removable)"
    log "already-loaded modules are unaffected until reboot; check with: lsmod"
}
```

Flag: `--blacklist-removable) BLACKLIST_REMOVABLE=1; shift ;;`

Define `IS_CONTAINER` near the top:

```bash
IS_CONTAINER=0
systemd-detect-virt --container --quiet 2>/dev/null && IS_CONTAINER=1
```

- [ ] **Step 4: Implement mod_pam**

```bash
USE_FAILLOCK=0

mod_pam() {
    section "PAM and login hardening"

    # Restrict su to the sudo group. pam_wheel defaults to group 'wheel', which
    # does not exist on Debian/Ubuntu — omitting group=sudo makes su unusable
    # for everyone, so it is passed explicitly.
    if [[ -f /etc/pam.d/su ]] && ! grep -q 'pam_wheel.so.*group=sudo' /etc/pam.d/su; then
        run bash -c "printf 'auth required pam_wheel.so use_uid group=sudo\n' >> /etc/pam.d/su"
        log "su restricted to members of the sudo group"
    else
        log "su restriction already present"
    fi

    write_file /etc/security/pwquality.conf 644 <<'EOF'
# Managed by harden-server.sh (pam module)
minlen = 14
minclass = 4
maxrepeat = 3
maxsequence = 3
dictcheck = 1
enforcing = 1
EOF
    # Honest labelling: this host authenticates with keys, has a locked root
    # password and NOPASSWD sudo, so there are no passwords for these rules to
    # govern. They matter only if a password login is added later.
    log "pwquality configured — note this is inert on a key-only host"

    if (( USE_FAILLOCK )); then
        write_file /etc/security/faillock.conf 644 <<'EOF'
# Managed by harden-server.sh (pam module, --faillock)
deny = 5
unlock_time = 900
fail_interval = 900
even_deny_root = no
EOF
        # Shipped as a pam-auth-update profile so package upgrades do not
        # rewrite common-auth out from under it.
        write_file /usr/share/pam-configs/harden-faillock 644 <<'EOF'
Name: Lock accounts after failed authentication attempts
Default: yes
Priority: 200
Auth-Type: Primary
Auth:
	[default=die]	pam_faillock.so authfail
	sufficient	pam_faillock.so authsucc
Auth-Initial:
	[default=die]	pam_faillock.so authfail
	sufficient	pam_faillock.so authsucc
EOF
        run env DEBIAN_FRONTEND=noninteractive pam-auth-update --package
        log "faillock enabled: 5 failures -> 900s lockout, root exempt"
        log "RECOVERY (needs console/KVM if you are locked out):"
        log "  faillock --user <name> --reset"
    else
        log "faillock not enabled (opt in with --faillock)"
        log "  On a key-only host with PasswordAuthentication no it guards a path"
        log "  that is already closed, while adding an account-lockout failure mode."
    fi
}
```

Flag: `--faillock) USE_FAILLOCK=1; shift ;;`

- [ ] **Step 5: Implement mod_shm**

```bash
SHM_EXEC=0

mod_shm() {
    section "Hardening /dev/shm"

    # harden-server.sh historically wrote an fstab entry for /run/shm. On modern
    # systemd /dev/shm is the real tmpfs and /run/shm is a symlink to it, so that
    # entry is at best redundant and is widely reported as not taking effect —
    # an audit would pass a configuration doing nothing. Remove it and target
    # the real mount.
    if grep -qE '^[^#]*\s/run/shm\s' /etc/fstab 2>/dev/null; then
        log "removing stale /run/shm fstab entry (superseded by /dev/shm)"
        run sed -ri '/^[^#]*[[:space:]]\/run\/shm[[:space:]]/d' /etc/fstab
    fi

    # nosuid and nodev have no functional cost. noexec does: it breaks headless
    # Chromium, some Docker workloads, and PyTorch dataloaders that use /dev/shm
    # for IPC — so it is skipped automatically where those are likely.
    local opts="defaults,nosuid,nodev"
    local why=""
    if (( SHM_EXEC )); then
        why="--shm-exec given"
    elif in_list docker "$SELECTED" || command -v docker >/dev/null 2>&1; then
        why="Docker present — containers commonly need exec on /dev/shm"
    else
        opts="$opts,noexec"
    fi

    if grep -qE '^[^#]*\s/dev/shm\s' /etc/fstab 2>/dev/null; then
        run sed -ri "s#^([^#]*[[:space:]])/dev/shm([[:space:]]+\S+[[:space:]]+)\S+#\1/dev/shm\2$opts#" /etc/fstab
    else
        run bash -c "printf 'tmpfs /dev/shm tmpfs %s 0 0\n' '$opts' >> /etc/fstab"
    fi
    run mount -o "remount,$opts" /dev/shm 2>/dev/null \
        || log "WARNING: remount of /dev/shm failed — options apply at next boot"

    log "/dev/shm: $opts"
    [[ -n "$why" ]] && log "  noexec NOT applied ($why)"
    log "  revert with: sudo mount -o remount,defaults /dev/shm  (and edit /etc/fstab)"
}
```

Flag: `--shm-exec) SHM_EXEC=1; shift ;;`

- [ ] **Step 6: Run tests**

```bash
sh tests/run-tests.sh
```

Expected: PASS.

- [ ] **Step 7: Verify on a VM**

```bash
sudo ./harden-server.sh --only kernelmod,pam,shm
findmnt /dev/shm                      # expect nosuid,nodev,noexec
modprobe -n -v dccp                   # expect "install /bin/true"
grep -c '/run/shm' /etc/fstab         # expect 0
su -                                  # expect refusal for a non-sudo user
```

Then confirm the Docker interaction:

```bash
sudo ./harden-server.sh --only shm --docker --dry-run
```

Expected: plan shows `nosuid,nodev` without `noexec`, and states why.

- [ ] **Step 8: Commit**

```bash
git add harden-server.sh tests/test-modules.sh
git commit -m "feat: add kernelmod, pam and shm modules"
```

---

## Task 10: harden-lxc.sh module system (POSIX)

**Files:**
- Modify: `harden-lxc.sh`
- Test: `tests/test-modules-lxc.sh`

**Interfaces:**
- Produces: the same surface as Tasks 2–5 but in POSIX sh — `MODULES_ALL`, `in_list`, `select_modules`, `list_modules`, `run`, `write_file`, `validate_args`, `main`, `HARDEN_SOURCE_ONLY` guard.

POSIX constraints, all of which the bash versions violate: no `local`, no `[[`, no `${var//x/y}`, no `+=`, no arrays, no `declare -F`.

- [ ] **Step 1: Write the failing tests**

Create `tests/test-modules-lxc.sh`:

```sh
#!/bin/sh
set -u
. "$REPO_ROOT/tests/helpers.sh"

SRC="$REPO_ROOT/harden-lxc.sh"

OUT=$(HARDEN_SOURCE_ONLY=1 sh -c '
    . "'"$SRC"'"
    echo "REGISTRY:$MODULES_ALL"
    for m in $MODULES_ALL; do
        command -v "mod_$m" >/dev/null 2>&1 || echo "MISSING:$m"
    done
' 2>&1)
assert_not_contains "every LXC module has a function" "$OUT" "MISSING:"
assert_contains "LXC has firewall module"  "$OUT" "firewall"
assert_contains "LXC has sshcrypto module" "$OUT" "sshcrypto"
assert_contains "LXC has pam module"       "$OUT" "pam"

# Host-owned subsystems must not appear as LXC modules.
for m in chrony swap mac auditd kernelmod docker crowdsec; do
    assert_not_contains "LXC has no $m module" "$OUT" "REGISTRY:$m"
done

sel() {
    HARDEN_SOURCE_ONLY=1 sh -c '
        . "'"$SRC"'"
        ONLY="$1"; SKIP="$2"
        select_modules && echo "$SELECTED"
    ' _ "$1" "$2" 2>&1
}
assert_eq "--only respects registry order" "firewall fail2ban" "$(sel 'fail2ban,firewall' '')"

OUT=$(sel 'auditd' ''); RC=$?
assert_rc       "naming a server-only module is an error" 1 "$RC"
assert_contains "…and lists the valid names" "$OUT" "firewall"

OUT=$(HARDEN_SOURCE_ONLY=1 sh -c '
    . "'"$SRC"'"; SELECTED="firewall perms"; NEW_USER=""; PUBKEY=""; validate_args
' 2>&1); RC=$?
assert_rc "LXC firewall/perms need no credentials" 0 "$RC"

finish
```

- [ ] **Step 2: Run to verify it fails**

```bash
sh tests/run-tests.sh
```

Expected: FAIL.

- [ ] **Step 3: Port the module system**

Registry:

```sh
MODULES_ALL="update packages user ssh sshcrypto firewall fail2ban updates sysctl pam shm perms lynis"
MODULES_DEFAULT_OFF=""
MODULES_NEED_APT="update packages firewall fail2ban updates lynis"

in_list() {
    case " $2 " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}
```

POSIX equivalents of the bash-only constructs:

```sh
# ${ONLY//,/ } has no POSIX equivalent — use tr.
comma_to_space() { printf '%s' "$1" | tr ',' ' '; }

select_modules() {
    if [ -n "$ONLY" ] && [ -n "$SKIP" ]; then
        echo "ERROR: --only and --skip are mutually exclusive" >&2
        return 1
    fi
    SELECTED=""
    if [ -n "$ONLY" ]; then
        validate_module_names "$ONLY" || return 1
        _want=$(comma_to_space "$ONLY")
        for m in $MODULES_ALL; do
            in_list "$m" "$_want" && SELECTED="$SELECTED $m"
        done
    else
        validate_module_names "$SKIP" || return 1
        _skip=$(comma_to_space "$SKIP")
        for m in $MODULES_ALL; do
            in_list "$m" "$_skip" && continue
            SELECTED="$SELECTED $m"
        done
    fi
    SELECTED=${SELECTED# }
    [ -n "$SELECTED" ] || { echo "ERROR: no modules selected" >&2; return 1; }
    return 0
}
```

`run()` and `write_file()` port directly — drop `local`, and use `${DRY_RUN}` numeric tests with `[ "$DRY_RUN" -eq 1 ]` instead of `(( ))`.

Map the existing sections to modules, mirroring Task 2:

| Function | Current lines |
|---|---|
| `mod_update` | 136–148 |
| `mod_packages` | 150–157 |
| `mod_user` | 159–193 |
| `mod_ssh` | 195–246 |
| `mod_sshcrypto` | — (Task 12) |
| `mod_firewall` | 248–314 |
| `mod_fail2ban` | 316–352 |
| `mod_updates` | 354–382 |
| `mod_sysctl` | 384–414 |
| `mod_pam` | — (Task 12) |
| `mod_shm` | — (Task 12) |
| `mod_perms` | 416–441 |
| `mod_lynis` | 443–459 |
| `mod_summary` | 461–486 |

`--skip-firewall` becomes an alias for `--skip firewall`; `--skip-lynis` for `--skip lynis`. Keep `DO_FIREWALL`/`RUN_LYNIS` assignments so the log line is unchanged.

The re-exec-through-tee logging block (lines 70–79) moves inside `main()`, before module dispatch, and is skipped entirely under `--dry-run`.

Port `need_pubkey_for_user` and `resolve_allowusers` verbatim minus `local`, using `[ ]` and `case` in place of `[[ ]]` and `=~`.

- [ ] **Step 4: Run tests**

```bash
sh tests/run-tests.sh
```

Expected: PASS, including the `dash -n` and `busybox ash -n` gates from Task 1.

- [ ] **Step 5: Verify in a container**

```bash
./harden-lxc.sh --list-modules
./harden-lxc.sh --only firewall --dry-run
./harden-lxc.sh --only sysctl,perms
```

Expected: the last runs with no `--user`/`--pubkey`. Repeat on an Alpine container to confirm busybox ash executes it, not just parses it.

- [ ] **Step 6: Commit**

```bash
git add harden-lxc.sh tests/test-modules-lxc.sh
git commit -m "refactor: add module system to harden-lxc.sh"
```

---

## Task 11: Container host detection and neutral wording

**Files:**
- Modify: `harden-lxc.sh`
- Test: `tests/test-container.sh`

**Interfaces:**
- Produces: `detect_container_host()` printing one of `pve lxd incus nspawn docker lxc-generic none`; `host_hint()` taking a topic and printing guidance; `--host-type` flag.

- [ ] **Step 1: Write the failing tests**

Create `tests/test-container.sh`:

```sh
#!/bin/sh
set -u
. "$REPO_ROOT/tests/helpers.sh"

SRC="$REPO_ROOT/harden-lxc.sh"

hint() {  # hint <host-type> <topic>
    HARDEN_SOURCE_ONLY=1 sh -c '
        . "'"$SRC"'"
        HOST_TYPE="$1"; host_hint "$2"
    ' _ "$1" "$2" 2>&1
}

assert_contains "pve memory hint uses pct"    "$(hint pve memory)"   "pct set"
assert_contains "pve shell hint uses pct"     "$(hint pve shell)"    "pct enter"
assert_contains "pve backup hint uses vzdump" "$(hint pve backup)"   "vzdump"

assert_contains "lxd memory hint uses lxc config" "$(hint lxd memory)" "lxc config set"
assert_contains "lxd shell hint uses lxc exec"    "$(hint lxd shell)"  "lxc exec"
assert_contains "lxd backup hint uses snapshot"   "$(hint lxd backup)" "lxc snapshot"

assert_contains "incus hints use the incus CLI" "$(hint incus memory)" "incus config set"

assert_contains "generic memory hint uses cgroup config" \
    "$(hint lxc-generic memory)" "lxc.cgroup2.memory.max"
assert_contains "generic shell hint uses lxc-attach" \
    "$(hint lxc-generic shell)" "lxc-attach"

# The generic case must not pick a side — it names both ecosystems.
GEN=$(hint lxc-generic backup)
assert_contains "generic backup mentions Proxmox"  "$GEN" "vzdump"
assert_contains "generic backup mentions LXD/Incus" "$GEN" "snapshot"

# Nothing may assume Proxmox unconditionally.
assert_not_contains "no unconditional pct in the summary" \
    "$(sed -n '/^mod_summary()/,/^}/p' "$SRC")" "pct set <ctid>"

# Detection returns a known value and never fails.
OUT=$(HARDEN_SOURCE_ONLY=1 sh -c '. "'"$SRC"'"; detect_container_host' 2>&1); RC=$?
assert_rc "detect_container_host succeeds" 0 "$RC"
case "$OUT" in
    pve|lxd|incus|nspawn|docker|lxc-generic|none) R=0 ;;
    *) R=1 ;;
esac
assert_rc "detect_container_host returns a known value" 0 "$R"

finish
```

- [ ] **Step 2: Run to verify it fails**

```bash
sh tests/run-tests.sh
```

Expected: FAIL — `host_hint: not found`.

- [ ] **Step 3: Implement detection**

```sh
HOST_TYPE=""

# Proxmox has no reliable in-container signal — /etc/pve exists on the host, not
# in the guest — so lxc-generic is the honest answer rather than an assumption.
# --host-type overrides when the operator knows better.
detect_container_host() {
    if [ -e /.dockerenv ]; then echo docker; return 0; fi
    if [ -e /dev/incus/sock ]; then echo incus; return 0; fi
    if [ -e /dev/lxd/sock ]; then echo lxd; return 0; fi
    _v=$(systemd-detect-virt --container 2>/dev/null || echo none)
    case "$_v" in
        systemd-nspawn) echo nspawn; return 0 ;;
        docker|podman)  echo docker; return 0 ;;
        none)
            if grep -qa 'container=' /proc/1/environ 2>/dev/null; then
                echo lxc-generic
            else
                echo none
            fi
            return 0 ;;
        *) echo lxc-generic; return 0 ;;
    esac
}

host_hint() {  # host_hint <memory|shell|firewall|backup|sysctl>
    case "$HOST_TYPE:$1" in
        pve:memory)   echo "pct set <ctid> --memory <MB> --swap <MB>" ;;
        pve:shell)    echo "pct enter <ctid>" ;;
        pve:firewall) echo "Proxmox firewall: Datacenter/Node -> CT -> Firewall -> default deny" ;;
        pve:backup)   echo "vzdump, or Proxmox Backup Server" ;;
        pve:sysctl)   echo "set kernel.*/fs.*/vm.* on the Proxmox node itself" ;;

        lxd:memory)   echo "lxc config set <name> limits.memory <size>" ;;
        lxd:shell)    echo "lxc exec <name> -- /bin/sh" ;;
        lxd:firewall) echo "the LXD host firewall, or a proxy device on the instance" ;;
        lxd:backup)   echo "lxc snapshot <name>, or lxc export <name>" ;;
        lxd:sysctl)   echo "set kernel.*/fs.*/vm.* on the LXD host" ;;

        incus:memory)   echo "incus config set <name> limits.memory <size>" ;;
        incus:shell)    echo "incus exec <name> -- /bin/sh" ;;
        incus:firewall) echo "the Incus host firewall, or a proxy device on the instance" ;;
        incus:backup)   echo "incus snapshot <name>, or incus export <name>" ;;
        incus:sysctl)   echo "set kernel.*/fs.*/vm.* on the Incus host" ;;

        nspawn:memory)   echo "systemd slice limits: MemoryMax= on the machine's scope" ;;
        nspawn:shell)    echo "machinectl shell <name>" ;;
        nspawn:firewall) echo "the host firewall" ;;
        nspawn:backup)   echo "back up the container root on the host" ;;
        nspawn:sysctl)   echo "set kernel.*/fs.*/vm.* on the host" ;;

        docker:memory)   echo "docker run --memory / compose 'mem_limit'" ;;
        docker:shell)    echo "docker exec -it <name> /bin/sh" ;;
        docker:firewall) echo "the Docker host firewall (note: published ports bypass UFW)" ;;
        docker:backup)   echo "rebuild from the image; persist state in volumes" ;;
        docker:sysctl)   echo "set kernel.*/fs.*/vm.* on the Docker host" ;;

        # Host flavour unknown: name both ecosystems rather than guessing one.
        *:memory)   echo "container config (lxc.cgroup2.memory.max), or 'pct set <ctid> --memory' on Proxmox / 'lxc config set <name> limits.memory' on LXD/Incus" ;;
        *:shell)    echo "lxc-attach -n <name>, or 'pct enter <ctid>' on Proxmox / 'lxc exec <name> -- sh' on LXD/Incus" ;;
        *:firewall) echo "the container host's firewall (Proxmox: Datacenter/Node -> CT -> Firewall)" ;;
        *:backup)   echo "host-level backup — vzdump/PBS on Proxmox, lxc/incus snapshot on LXD/Incus" ;;
        *:sysctl)   echo "set kernel.*/fs.*/vm.* on the container host" ;;
        *) echo "see your container host's documentation" ;;
    esac
}
```

Flag and initialisation:

```sh
        --host-type) HOST_TYPE="$2"; shift 2 ;;
```

In `main()`, before the summary:

```sh
    if [ -z "$HOST_TYPE" ]; then
        HOST_TYPE=$(detect_container_host)
    fi
    case "$HOST_TYPE" in
        pve|lxd|incus|nspawn|docker|lxc-generic|generic|none) ;;
        *) die "invalid --host-type: $HOST_TYPE (pve|lxd|incus|nspawn|generic)" ;;
    esac
    [ "$HOST_TYPE" = generic ] && HOST_TYPE=lxc-generic
```

- [ ] **Step 4: Rewrite the summary to use the lookup**

Replace the hardcoded Proxmox block (currently lines 478–485) with:

```sh
    log " Detected container host: $HOST_TYPE (override with --host-type)"
    log ""
    log " These cannot be done inside the container — they belong to the host:"
    log "   - auditd: the kernel audit subsystem is not namespaced; run it on the host"
    log "   - AppArmor/SELinux: the host confines this container"
    log "   - kernel module blacklisting: the host owns module loading"
    log "   - kernel-global sysctls: $(host_hint sysctl)"
    log "   - memory/swap limits: $(host_hint memory)"
    log "   - time sync: containers inherit the host clock; run chrony on the host"
    log "   - firewall (if the in-container one could not start): $(host_hint firewall)"
    log "   - backups: $(host_hint backup)"
    log "   - recovery shell from the host: $(host_hint shell)"
```

Also replace the two hardcoded Proxmox references in `mod_firewall` (currently lines 308–309) and `mod_perms` (line 441) with `$(host_hint firewall)` and `$(host_hint shell)`.

- [ ] **Step 5: Run tests**

```bash
sh tests/run-tests.sh
```

Expected: PASS.

- [ ] **Step 6: Verify wording across host types**

```bash
./harden-lxc.sh --only perms --host-type lxd 2>&1 | grep -A12 'container host'
./harden-lxc.sh --only perms --host-type pve 2>&1 | grep -A12 'container host'
./harden-lxc.sh --only perms 2>&1 | grep -A12 'container host'
```

Expected: LXD output mentions `lxc config`/`lxc snapshot` and never `pct`; PVE output mentions `pct`/`vzdump`; the auto-detected run on a Proxmox CT reports `lxc-generic` and names both ecosystems.

- [ ] **Step 7: Commit**

```bash
git add harden-lxc.sh tests/test-container.sh
git commit -m "feat: detect container host type instead of assuming Proxmox"
```

---

## Task 12: LXC feature parity

**Files:**
- Modify: `harden-lxc.sh`
- Test: `tests/test-modules-lxc.sh`

**Interfaces:**
- Consumes: `write_file`, `run`, `host_hint` from Tasks 10–11.
- Produces: `mod_sshcrypto`, `mod_pam`, `mod_shm` in POSIX sh; socket-activation handling in `mod_ssh`.

- [ ] **Step 1: Write the failing tests**

Append to `tests/test-modules-lxc.sh` before `finish`:

```sh
LBLOCK=$(sed -n '/>>> PINNED: ssh-algorithms/,/<<< PINNED: ssh-algorithms/p' "$SRC")
assert_contains "LXC pins ssh algorithms" "$LBLOCK" "KexAlgorithms"

LSSH=$(sed -n '/^mod_ssh()/,/^}/p' "$SRC")
assert_contains "LXC handles ssh.socket"    "$LSSH" "ssh.socket"
assert_contains "LXC verifies the listener" "$LSSH" "verify_ssh_listener"

LPAM=$(sed -n '/^mod_pam()/,/^}/p' "$SRC")
assert_contains "LXC pam passes group=sudo" "$LPAM" "group=sudo"

LSHM=$(sed -n '/^mod_shm()/,/^}/p' "$SRC")
assert_contains "LXC shm is best-effort" "$LSHM" "best-effort"

# Alpine has no sudo group and no pam-auth-update; the module must branch.
assert_contains "LXC pam branches for Alpine" "$LPAM" "alpine"
```

- [ ] **Step 2: Run to verify it fails**

```bash
sh tests/run-tests.sh
```

Expected: FAIL.

- [ ] **Step 3: Port sshcrypto**

Copy `mod_sshcrypto` from `harden-server.sh` verbatim including the `PINNED: ssh-algorithms` marker block — the consistency checker in Task 16 asserts the two match, so any drift is caught. POSIX adjustments: drop `local` (prefix locals with `_`), replace `(( bits < 3072 ))` with `[ "$bits" -lt 3072 ]`, replace `[[ -e ... ]]` with `[ -e ... ]`.

Alpine's `sshd` lives at `/usr/sbin/sshd` and may not be on `PATH`; reuse the existing `$(command -v sshd || echo /usr/sbin/sshd)` idiom from line 239.

- [ ] **Step 4: Port the socket-activation fix**

Ubuntu LXC containers run systemd and are affected identically. Add `ssh_socket_active()` and `verify_ssh_listener()` from Task 6, guarded so Alpine (OpenRC, no systemctl) short-circuits:

```sh
ssh_socket_active() {
    [ "$OS" = debian ] || return 1
    systemctl cat ssh.socket >/dev/null 2>&1 || return 1
    systemctl is-enabled ssh.socket >/dev/null 2>&1 \
        || systemctl is-active ssh.socket >/dev/null 2>&1
}
```

`verify_ssh_listener` uses `ss` where available and falls back to `netstat -tln` for busybox:

```sh
verify_ssh_listener() {
    _p="$1"; _i=0
    while [ "$_i" -lt 5 ]; do
        if command -v ss >/dev/null 2>&1; then
            ss -tln 2>/dev/null | grep -qE "[:.]${_p}[[:space:]]" && return 0
        else
            netstat -tln 2>/dev/null | grep -qE "[:.]${_p}[[:space:]]" && return 0
        fi
        _i=$((_i + 1)); sleep 1
    done
    return 1
}
```

- [ ] **Step 5: Port pam and shm**

`mod_pam` — same as Task 9, branching on `$OS`:

```sh
mod_pam() {
    section "PAM and login hardening"
    if [ "$OS" = alpine ]; then
        log "Alpine: no pam_wheel/pwquality stack in the default install — skipping"
        log "  (su is already restricted to the wheel group by busybox)"
        return 0
    fi
    # ... Debian/Ubuntu body identical to harden-server.sh mod_pam ...
}
```

`mod_shm` — same logic, but the remount frequently fails in an unprivileged container, which is reported rather than fatal:

```sh
    if ! run mount -o "remount,$_opts" /dev/shm 2>/dev/null; then
        log "remount of /dev/shm failed — best-effort in an unprivileged container;"
        log "  the fstab entry applies if this container is ever run privileged."
    fi
```

Add `sshcrypto pam shm` to `MODULES_ALL` in registry order: `update packages user ssh sshcrypto firewall fail2ban updates sysctl pam shm perms lynis`.

- [ ] **Step 6: Run tests**

```bash
sh tests/run-tests.sh
```

Expected: PASS, including `dash -n` and `busybox ash -n`.

- [ ] **Step 7: Verify in containers**

On a Debian LXC:

```bash
./harden-lxc.sh --user deploy --pubkey-file /root/k.pub
ssh-audit localhost -p 2222
./harden-lxc.sh --only sshcrypto,pam,shm     # idempotency: clean no-op
```

On an Alpine LXC:

```bash
./harden-lxc.sh --user deploy --pubkey-file /root/k.pub
```

Expected: completes; `pam` reports the Alpine skip rather than failing.

On an Ubuntu 24.04 LXC:

```bash
./harden-lxc.sh --only ssh --user deploy --ssh-port 2222
ss -tlnp | grep sshd     # expect 2222, not 22
```

- [ ] **Step 8: Commit**

```bash
git add harden-lxc.sh tests/test-modules-lxc.sh
git commit -m "feat: bring sshcrypto, pam, shm and the socket fix to harden-lxc.sh"
```

---

## Task 13: audit-server.sh — new checks

**Files:**
- Modify: `audit-server.sh`
- Test: manual, on a VM (the auditor's checks read live system state; unit-testing them would mean mocking `sshd -T`, `findmnt` and `modprobe`, which tests the mocks rather than the checks)

**Interfaces:**
- Consumes: `ok()`, `warn()`, `bad()`, `record()`, `check_perm()`, `$SSHD_DROPIN`, `$SSH_PRECEDENCE`, `$SSH_RELOAD` — all existing.
- Produces: new checks in the SSH, kernel and filesystem sections.

- [ ] **Step 1: Add SSH crypto checks**

In the SSH section after the existing `kbdinteractiveauthentication` check, add. All are `[manual]` — anything touching sshd can cost remote access, per the existing classification rule:

```bash
    check_algos() {  # check_algos <sshd -T key> <label> <bad-pattern>
        local got="$(get "$1")"
        if [[ -z "$got" ]]; then
            info "$2: not reported by sshd -T"
        elif echo "$got" | grep -qiE "$3"; then
            warn "$2 include weak algorithms" \
"Run the sshcrypto module to replace them, or edit
/etc/ssh/sshd_config.d/98-crypto.conf by hand:
\$ sudo ./harden-server.sh --only sshcrypto
Current: $got
Verify afterwards with ssh-audit (see --ssh-audit):
\$ ssh-audit localhost -p $SSH_PORT
$SSH_RELOAD"
        else
            ok "$2 are all strong"
        fi
    }
    check_algos kexalgorithms  "SSH key-exchange algorithms" 'sha1|group1-|group14-sha1'
    check_algos ciphers        "SSH ciphers"                 'cbc|arcfour|3des'
    check_algos macs           "SSH MACs"                    'md5|sha1-|-96|^hmac-sha2-[0-9]+,|,hmac-sha2-[0-9]+,'

    for hk in /etc/ssh/ssh_host_dsa_key /etc/ssh/ssh_host_ecdsa_key; do
        [[ -e "$hk" ]] && warn "weak host key present: $(basename "$hk")" \
"DSA is broken; ECDSA relies on NIST curves. Clients may negotiate them.
Removing a host key changes this server's fingerprint — clients will warn on
next connect.
\$ sudo rm -f $hk ${hk}.pub
$SSH_RELOAD"
    done

    if [[ -e /etc/ssh/ssh_host_rsa_key.pub ]]; then
        RSA_BITS=$(ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub 2>/dev/null | awk '{print $1}')
        if [[ -n "$RSA_BITS" ]] && (( RSA_BITS < 3072 )); then
            warn "RSA host key is only ${RSA_BITS} bits" \
"A short host key weakens the handshake regardless of the cipher suite.
Regenerating changes the fingerprint — clients will warn on next connect.
\$ sudo rm -f /etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_rsa_key.pub
\$ sudo ssh-keygen -q -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key -N ''
$SSH_RELOAD"
        else
            ok "RSA host key is ${RSA_BITS:-?} bits"
        fi
    fi

    if [[ -s /etc/ssh/moduli ]]; then
        SMALL=$(awk '$1 !~ /^#/ && $5 < 3071' /etc/ssh/moduli 2>/dev/null | wc -l)
        (( SMALL == 0 )) \
            && ok "DH moduli are all >= 3072 bits" \
            || warn "$SMALL DH moduli below 3072 bits" \
"Small groups undermine diffie-hellman-group-exchange.
\$ sudo awk '\$1 ~ /^#/ || \$5 >= 3071' /etc/ssh/moduli > /tmp/moduli.safe
\$ sudo test -s /tmp/moduli.safe && sudo install -m 644 /tmp/moduli.safe /etc/ssh/moduli
$SSH_RELOAD"
    fi
```

- [ ] **Step 2: Distinguish socket-activation misconfiguration**

Replace the existing listener check body so a socket-activated mismatch reports its own cause rather than the generic "nothing listening":

```bash
    if ss -tlnp 2>/dev/null | grep -q ":${SSH_PORT} "; then
        ok "sshd is listening on port $SSH_PORT"
    elif systemctl is-active ssh.socket >/dev/null 2>&1; then
        bad "ssh.socket is active and is NOT listening on $SSH_PORT" \
"On Ubuntu 22.10+ ssh.socket owns the listening port and the Port directive in
sshd_config is ignored — so the config can say $SSH_PORT while the host still
listens on 22. Actual listeners:
\$ sudo ss -tlnp | grep sshd
Fix by setting the port on the socket (keep your session open, and open the new
port in UFW and any cloud/host firewall FIRST):
\$ sudo ./harden-server.sh --only ssh --ssh-port $SSH_PORT
or by hand:
\$ sudo mkdir -p /etc/systemd/system/ssh.socket.d
\$ printf '[Socket]\nListenStream=\nListenStream=$SSH_PORT\n' | sudo tee /etc/systemd/system/ssh.socket.d/10-hardening.conf
\$ sudo systemctl daemon-reload && sudo systemctl restart ssh.socket"
    else
        bad "nothing listening on port $SSH_PORT" \
"...existing remediation text unchanged..."
    fi
```

- [ ] **Step 3: Add kernel module, PAM and /dev/shm checks**

New section after the sysctl section:

```bash
hdr "Kernel modules"
if (( IS_CONTAINER )); then
    info "container — module loading is the host's responsibility, skipped"
else
    BLOCKED=0; UNBLOCKED=""
    for m in dccp sctp rds tipc cramfs freevxfs jffs2 hfs hfsplus udf; do
        if modprobe -n -v "$m" 2>&1 | grep -qE '(install +/bin/(true|false)|not found)'; then
            BLOCKED=$((BLOCKED+1))
        else
            UNBLOCKED="$UNBLOCKED $m"
        fi
    done
    [[ -z "$UNBLOCKED" ]] \
        && ok "all $BLOCKED uncommon net/fs modules are blocked" \
        || warn "loadable uncommon modules:$UNBLOCKED" \
"Unused protocols and filesystems are attack surface with a CVE history.
\$ sudo ./harden-server.sh --only kernelmod
Already-loaded modules stay loaded until reboot — check with 'lsmod'." auto
fi

hdr "PAM and login"
if grep -q 'pam_wheel.so.*group=sudo' /etc/pam.d/su 2>/dev/null; then
    ok "su is restricted to the sudo group"
else
    warn "su is not restricted to the sudo group" \
"Any account with a shell can attempt su. Note pam_wheel defaults to group
'wheel', which does not exist on Debian/Ubuntu — group=sudo is required or su
becomes unusable for everyone.
\$ echo 'auth required pam_wheel.so use_uid group=sudo' | sudo tee -a /etc/pam.d/su" auto
fi

if [[ -f /etc/security/faillock.conf ]] && grep -qE '^\s*deny\s*=' /etc/security/faillock.conf; then
    ok "faillock is configured ($(grep -oP '^\s*deny\s*=\s*\K\d+' /etc/security/faillock.conf) failures)"
else
    info "faillock not configured — opt-in via 'harden-server.sh --faillock'"
    info "  On a key-only host it guards a path PasswordAuthentication no already closes."
fi

hdr "Shared memory"
if grep -qE '^[^#]*\s/run/shm\s' /etc/fstab 2>/dev/null; then
    warn "stale /run/shm entry in /etc/fstab" \
"/dev/shm is the real tmpfs on modern systemd; /run/shm is a symlink to it, so
this entry is not applying the options it appears to.
\$ sudo sed -ri '/^[^#]*[[:space:]]\/run\/shm[[:space:]]/d' /etc/fstab
\$ sudo ./harden-server.sh --only shm" auto
fi
SHM_OPTS=$(findmnt -no OPTIONS /dev/shm 2>/dev/null)
if [[ -z "$SHM_OPTS" ]]; then
    info "/dev/shm not found as a mount point"
else
    for o in nosuid nodev; do
        [[ "$SHM_OPTS" == *"$o"* ]] \
            && ok "/dev/shm has $o" \
            || warn "/dev/shm is missing $o" \
"\$ sudo mount -o remount,nosuid,nodev /dev/shm
Persist it via /etc/fstab:
\$ sudo ./harden-server.sh --only shm" auto
    done
    # noexec is a judgement call — it breaks headless Chromium, some Docker
    # workloads and PyTorch dataloaders — so its absence is never a FAIL.
    [[ "$SHM_OPTS" == *noexec* ]] \
        && ok "/dev/shm has noexec" \
        || info "/dev/shm lacks noexec — deliberate if this host runs Docker or headless browsers"
fi
```

- [ ] **Step 4: Verify on a VM**

```bash
sudo ./audit-server.sh --ssh-port 2222 --user deploy
```

Expected: new checks appear; on a host hardened by Tasks 6–9 they all PASS. Then confirm the auditor detects a regression it should:

```bash
sudo rm -f /etc/modprobe.d/99-hardening-blacklist.conf
sudo ./audit-server.sh --ssh-port 2222 --user deploy    # expect the kernelmod WARN
sudo ./audit-server.sh --ssh-port 2222 --user deploy --remediate --dry-run
```

Expected: the `--remediate` path proposes `harden-server.sh --only kernelmod`, and because that is not a package install it is not refused by `is_install_cmd`. Confirm the exit code still reflects pre-remediation state.

- [ ] **Step 5: Commit**

```bash
git add audit-server.sh
git commit -m "feat: audit SSH crypto, kernel modules, PAM and /dev/shm"
```

---

## Task 14: audit-server.sh — optional ssh-audit and kernel-hardening-checker scans

**Files:**
- Modify: `audit-server.sh`

**Interfaces:**
- Produces: `--ssh-audit` and `--kernel-check` flags, following the existing Lynis pattern — report when the tool is absent, never install it.

- [ ] **Step 1: Add the flags**

```bash
RUN_SSH_AUDIT=0
RUN_KERNEL_CHECK=0
```

```bash
        --ssh-audit)     RUN_SSH_AUDIT=1; shift ;;
        --kernel-check)  RUN_KERNEL_CHECK=1; shift ;;
```

Both default off so cron behaviour and runtime are unchanged. Update the usage block at lines 18–47 (which `-h` prints via `sed -n '2,47p'` — extend that range if the header grows).

- [ ] **Step 2: Add the ssh-audit section**

Place it after the Lynis section:

```bash
if (( RUN_SSH_AUDIT )); then
    hdr "ssh-audit"
    if command -v ssh-audit >/dev/null 2>&1; then
        SA_OUT=$(ssh-audit -n -p "$SSH_PORT" 127.0.0.1 2>&1); SA_RC=$?
        SA_FAIL=$(printf '%s\n' "$SA_OUT" | grep -c '(fail)')
        SA_WARN=$(printf '%s\n' "$SA_OUT" | grep -c '(warn)')
        if (( SA_RC == 0 )); then
            ok "ssh-audit: no failures ($SA_WARN warning(s))"
        else
            warn "ssh-audit: $SA_FAIL failure(s), $SA_WARN warning(s)" \
"Each line below is an algorithm ssh-audit rates as unsafe or deprecated.
$(printf '%s\n' "$SA_OUT" | grep -E '\(fail\)|\(warn\)' | sed 's/^/    /')
Apply the project's algorithm set:
\$ sudo ./harden-server.sh --only sshcrypto
Then re-check:
\$ ssh-audit -p $SSH_PORT 127.0.0.1"
        fi
        printf '%s\n' "$SA_OUT" | sed 's/^/    /'
    else
        info "ssh-audit is not installed — installing is out of scope for the auditor"
        info "  pip3 install ssh-audit    (or: snap install ssh-audit)"
        info "  then: ssh-audit -p $SSH_PORT 127.0.0.1"
    fi
fi
```

- [ ] **Step 3: Add the kernel-hardening-checker section**

```bash
if (( RUN_KERNEL_CHECK )); then
    hdr "kernel-hardening-checker"
    if (( IS_CONTAINER )); then
        info "container — the kernel belongs to the host; run this check there"
    elif command -v kernel-hardening-checker >/dev/null 2>&1; then
        KHC_OUT=$(kernel-hardening-checker -a -m show_fail 2>&1)
        KHC_FAIL=$(printf '%s\n' "$KHC_OUT" | grep -c '| FAIL')
        if (( KHC_FAIL == 0 )); then
            ok "kernel-hardening-checker: no failures"
        else
            warn "kernel-hardening-checker: $KHC_FAIL failing option(s)" \
"Most failures are kernel BUILD options (CONFIG_*), fixable only by running a
different kernel — not by configuration. The subset that is actionable at
runtime is sysctl, which this audit already checks separately, and the kernel
cmdline, which this project deliberately does not modify: a typo in
GRUB_CMDLINE_LINUX_DEFAULT plus update-grub yields an unbootable host, and
lockdown=confidentiality breaks DKMS modules including ZFS.
Review the full output, then decide per item:
\$ sudo kernel-hardening-checker -a
Distro-hardened kernels (Ubuntu's linux-image-generic) already set most of the
build options; a stock cloud kernel will show many FAILs that are not defects."
        fi
        printf '%s\n' "$KHC_OUT" | grep '| FAIL' | head -40 | sed 's/^/    /'
        (( KHC_FAIL > 40 )) && info "  ... $((KHC_FAIL - 40)) more (run the tool directly)"
    else
        info "kernel-hardening-checker is not installed — installing is out of scope"
        info "  pipx install git+https://github.com/a13xp0p0v/kernel-hardening-checker"
        info "  then: sudo kernel-hardening-checker -a"
    fi
fi
```

- [ ] **Step 4: Verify on a VM**

```bash
sudo ./audit-server.sh --ssh-port 2222 --user deploy --ssh-audit --kernel-check
```

Expected: after Task 7, ssh-audit reports no failures. Confirm the absent-tool path is graceful:

```bash
sudo mv "$(command -v ssh-audit)" /tmp/ && sudo ./audit-server.sh --ssh-audit; sudo mv /tmp/ssh-audit "$(dirname "$(command -v python3)")/"
```

Expected: INFO, not FAIL, and the exit code is unaffected.

- [ ] **Step 5: Confirm cron behaviour is unchanged**

```bash
sudo ./audit-server.sh --ssh-port 2222 --user deploy | grep -cE 'ssh-audit|kernel-hardening'
```

Expected: `0` — neither scan runs without its flag.

- [ ] **Step 6: Commit**

```bash
git add audit-server.sh
git commit -m "feat: add optional --ssh-audit and --kernel-check scans"
```

---

## Task 15: audit-server.sh — container host neutrality

**Files:**
- Modify: `audit-server.sh`
- Test: `tests/test-container.sh`

**Interfaces:**
- Consumes: the `detect_container_host()`/`host_hint()` design from Task 11.
- Produces: the same two functions in `audit-server.sh`, plus `--host-type`.

- [ ] **Step 1: Write the failing test**

Append to `tests/test-container.sh` before `finish`:

```sh
ASRC="$REPO_ROOT/audit-server.sh"

# The auditor must carry the same host abstraction, since it also prints
# container guidance.
assert_contains "auditor has detect_container_host" "$(cat "$ASRC")" "detect_container_host"
assert_contains "auditor has host_hint"             "$(cat "$ASRC")" "host_hint()"
assert_contains "auditor accepts --host-type"       "$(cat "$ASRC")" -- "--host-type"

# The PVE-host exceptions are about the host this audit runs ON, and must stay.
assert_contains "PVE rp_filter exception retained" "$(cat "$ASRC")" "IS_PVE"
```

- [ ] **Step 2: Run to verify it fails**

```bash
sh tests/run-tests.sh
```

Expected: FAIL.

- [ ] **Step 3: Port the helpers**

Copy `detect_container_host()` and `host_hint()` from `harden-lxc.sh` into `audit-server.sh` (bash is a superset, so they port unchanged), add the `--host-type` flag, and resolve `HOST_TYPE` once near the existing `IS_CONTAINER` detection at lines 127–131.

`IS_PVE` is a distinct concept and stays exactly as it is: it answers "is *this* machine a Proxmox node", which drives the `rp_filter=2` tolerance and the refusal to auto-lock the root password. `HOST_TYPE` answers "what kind of container am I inside". Both can be true at once. Add a comment saying so, because the two are easy to confuse.

- [ ] **Step 4: Use the hints in container-skip messages**

Wherever the auditor skips a host-managed subsystem in a container, append the relevant hint. For example in the auditd section:

```bash
    info "container — auditd is not namespaced; run it on the container host"
    info "  host shell: $(host_hint shell)"
```

and in the sysctl section:

```bash
    info "container — kernel-global sysctls are host-owned: $(host_hint sysctl)"
```

- [ ] **Step 5: Run tests and verify**

```bash
sh tests/run-tests.sh
sudo ./audit-server.sh --host-type lxd --user deploy 2>&1 | grep -i 'host shell'
```

Expected: PASS, and the LXD run shows `lxc exec`, never `pct enter`.

- [ ] **Step 6: Commit**

```bash
git add audit-server.sh tests/test-container.sh
git commit -m "feat: make auditor container guidance host-type aware"
```

---

## Task 16: Consistency checker

**Files:**
- Create: `tools/check-consistency.sh`, `tests/test-consistency.sh`

**Interfaces:**
- Consumes: `>>> PINNED: <name>` / `<<< PINNED: <name>` marker blocks added in Tasks 7, 8 and 9.
- Produces: a checker that fails with a diff when the same block name differs between scripts.

Single-file portability rules out a shared library, so the same desired state is written in three places. This is the guard that replaces the abstraction we are deliberately not building.

- [ ] **Step 1: Write the failing test**

Create `tests/test-consistency.sh`:

```sh
#!/bin/sh
set -u
. "$REPO_ROOT/tests/helpers.sh"
new_fixture

TOOL="$REPO_ROOT/tools/check-consistency.sh"

sh "$TOOL" >/dev/null 2>&1
assert_rc "repo is currently consistent" 0 $?

# Introduce drift in a copy and confirm it is caught.
mkdir -p "$FIXTURE/repo"
cp "$REPO_ROOT/harden-server.sh" "$REPO_ROOT/harden-lxc.sh" "$REPO_ROOT/audit-server.sh" "$FIXTURE/repo/"
sed -i 's/chacha20-poly1305@openssh.com/aes256-cbc/' "$FIXTURE/repo/harden-lxc.sh"
OUT=$(REPO_ROOT="$FIXTURE/repo" sh "$TOOL" 2>&1); RC=$?
assert_rc       "drift is detected"        1 "$RC"
assert_contains "drift names the block"    "$OUT" "ssh-algorithms"
assert_contains "drift names the file"     "$OUT" "harden-lxc.sh"
assert_contains "drift shows the diff"     "$OUT" "aes256-cbc"

finish
```

- [ ] **Step 2: Run to verify it fails**

```bash
sh tests/run-tests.sh
```

Expected: FAIL — the tool does not exist.

- [ ] **Step 3: Implement the checker**

Create `tools/check-consistency.sh`:

```sh
#!/bin/sh
# Assert that PINNED blocks agree across the scripts.
#
# Each script is standalone by design — none may source another — so the same
# desired state is written more than once. Rather than build an abstraction that
# would break that portability, the duplicated regions are marked:
#
#   # >>> PINNED: <name>
#   ...
#   # <<< PINNED: <name>
#
# Every file declaring a given block must declare it identically. A file that
# does not declare a block is not in scope for it (harden-lxc.sh has no
# kernel-modules block — the host owns module loading).
set -u
REPO_ROOT=${REPO_ROOT:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}
FILES="harden-server.sh harden-lxc.sh audit-server.sh"
BLOCKS="ssh-algorithms auditd-rules kernel-modules"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

extract() {  # extract <file> <block>
    sed -n "/>>> PINNED: $2\$/,/<<< PINNED: $2\$/p" "$1" 2>/dev/null \
        | sed '1d;$d' \
        | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' \
        | grep -v '^#' \
        | grep -v '^$'
}

RC=0
for b in $BLOCKS; do
    REF=""
    REF_FILE=""
    for f in $FILES; do
        [ -e "$REPO_ROOT/$f" ] || continue
        grep -q ">>> PINNED: $b\$" "$REPO_ROOT/$f" 2>/dev/null || continue
        extract "$REPO_ROOT/$f" "$b" > "$TMP/$f.$b"
        if [ ! -s "$TMP/$f.$b" ]; then
            printf 'FAIL [%s] %s: block is empty\n' "$b" "$f"
            RC=1
            continue
        fi
        if [ -z "$REF_FILE" ]; then
            REF="$TMP/$f.$b"
            REF_FILE="$f"
            continue
        fi
        if ! cmp -s "$REF" "$TMP/$f.$b"; then
            printf 'FAIL [%s] %s differs from %s:\n' "$b" "$f" "$REF_FILE"
            diff -u "$REF" "$TMP/$f.$b" | sed 's/^/    /'
            RC=1
        fi
    done
    [ -n "$REF_FILE" ] || printf 'note [%s] declared in no file\n' "$b"
done

[ "$RC" -eq 0 ] && echo "consistency: all PINNED blocks agree"
exit "$RC"
```

- [ ] **Step 4: Run tests**

```bash
sh tests/run-tests.sh
```

Expected: PASS. If `ssh-algorithms` reports drift between `harden-server.sh` and `harden-lxc.sh`, that is the checker working — reconcile the two blocks.

- [ ] **Step 5: Commit**

```bash
git add tools/check-consistency.sh tests/test-consistency.sh
git commit -m "test: assert PINNED blocks agree across the scripts"
```

---

## Task 17: README

**Files:**
- Modify: `README.md`

- [ ] **Step 1: Update the script table**

Remove the `harden-auditd.sh` row. Add a `tests/` and `tools/` note. The table becomes:

| Script | Target | Shell |
|---|---|---|
| `harden-server.sh` | Debian 11/12, Ubuntu 20.04–24.04 (VM / bare metal) | bash |
| `harden-lxc.sh` | Containers — Debian, Ubuntu, Alpine (Proxmox, LXD, Incus, plain LXC) | POSIX sh |
| `audit-server.sh` | Posture check + remediation guidance (systemd hosts) | bash |

- [ ] **Step 2: Add a "Running part of the hardening" section**

Place it immediately after Quick start — this is the headline feature:

````markdown
## Running part of the hardening

Every step is a named module. Re-harden one subsystem on a host that is already
partly hardened, without touching anything else:

```bash
sudo ./harden-server.sh --list-modules          # what exists, and what each needs
sudo ./harden-server.sh --only ufw,fail2ban     # no --user or --pubkey needed
sudo ./harden-server.sh --only auditd
sudo ./harden-server.sh --skip ssh,user         # everything except those
sudo ./harden-server.sh --only sshcrypto --dry-run
```

Credentials are demanded per module, not per script:

- `--user` is required only by the `user` module.
- `--pubkey` is required only when that account does not already have a usable
  key. Re-running against an existing key-authenticated user reports the
  existing key's fingerprint and changes nothing.
- The `ssh` module resolves `AllowUsers` from `--user`, else from the existing
  `99-hardening.conf`, else it **refuses to run** rather than write a drop-in
  that could lock you out.
- Every other module needs neither.

`--only` names the set exactly and ignores the `--crowdsec`/`--docker` defaults,
so `--only crowdsec` runs CrowdSec on its own.

Because only the modules needing `apt` enforce the Debian/Ubuntu check,
`--only auditd`, `--only sysctl`, `--only perms`, `--only pam` and `--only shm`
also work on other systemd distributions.
````

- [ ] **Step 3: Add the harden-auditd.sh migration note**

````markdown
### Migrating from harden-auditd.sh

`harden-auditd.sh` has been folded into the `auditd` module and removed. Its
behaviour — verifying rules are *loaded* rather than merely written, the
`auditctl -R` fallback for the `augenrules` "No change" trap, modern rule
syntax, and pruning rules that name absent paths — is unchanged.

| Old | New |
|---|---|
| `./harden-auditd.sh` | `./harden-server.sh --only auditd` |
| `./harden-auditd.sh --quiet-rules` | `./harden-server.sh --only auditd --quiet-rules` |
| `./harden-auditd.sh --immutable` | `./harden-server.sh --only auditd --immutable` |
| `./harden-auditd.sh --dry-run` | `./harden-server.sh --only auditd --dry-run` |
| `./harden-auditd.sh --revert` | `./harden-server.sh --only auditd --revert` |

The module additionally installs auditd when it is absent; pass `--no-install`
for the old behaviour of only configuring what is already there.
````

- [ ] **Step 4: Document the new modules and flags**

Add to the `harden-server.sh` options table: `--only`, `--skip`, `--list-modules`, `--dry-run`, `--faillock`, `--blacklist-removable`, `--shm-exec`, `--no-install`, and the auditd flags. Add to `harden-lxc.sh`: `--only`, `--skip`, `--list-modules`, `--dry-run`, `--host-type`. Add to `audit-server.sh`: `--ssh-audit`, `--kernel-check`, `--host-type`.

Add numbered entries to "What it configures" for `sshcrypto`, `kernelmod`, `pam` and `shm`, each stating the trade-off:

- **sshcrypto** — states that removing DSA/ECDSA host keys changes the server fingerprint and clients will warn on next connect.
- **pam** — states that `pwquality` is inert on a key-only host, and that `faillock` is opt-in because on a host with `PasswordAuthentication no` it guards an already-closed path while adding a lockout failure mode whose recovery needs console access.
- **shm** — states that `noexec` is skipped automatically when Docker is present, and gives the one-line revert.
- **kernelmod** — states that already-loaded modules are unaffected until reboot, and that removable-media modules are opt-in.

- [ ] **Step 5: Replace Proxmox-specific LXC wording**

In the `harden-lxc.sh` section, retitle "Deliberately NOT done in a container" guidance to reference the detected host type, document `--host-type`, and replace the hardcoded `pct` examples with a short table covering Proxmox, LXD/Incus and plain LXC. Keep `pct push`/`pct enter` in the quick-start example but label it "for a Proxmox container" as it already is.

- [ ] **Step 6: Update the testing section**

````markdown
## Testing

```bash
sh tests/run-tests.sh          # argument parsing, module selection, dry-run, consistency
sh tools/check-consistency.sh  # PINNED blocks agree across scripts
```

These need no root and no Linux target — they run under Git Bash on Windows.
Install `shellcheck`, `dash` and `busybox` to enable the linting and POSIX
gates; they are skipped with a notice when absent.

System behaviour still needs a throwaway VM or container per platform — see the
burn-in matrix below.
````

- [ ] **Step 7: Update the repository layout block**

```
harden-server.sh          # VM / bare-metal hardening (bash, Debian/Ubuntu)
harden-lxc.sh             # container hardening (POSIX sh, Debian/Ubuntu/Alpine)
audit-server.sh           # recurring posture audit + remediation guidance (bash)
tools/check-consistency.sh
tests/                    # dependency-free test suite
docs/superpowers/         # design specs and implementation plans
README.md
```

- [ ] **Step 8: Commit**

```bash
git add README.md
git commit -m "docs: document the module system and harden-auditd.sh migration"
```

---

## Task 18: Burn-in

No code. This is the gate before the work is trusted, and it is the only place system behaviour is verified.

**Files:** none — record results in the PR or commit message.

- [ ] **Step 1: Run the full offline suite**

```bash
sh tests/run-tests.sh
```

Expected: all files pass, with no `skip` lines on a machine that has shellcheck, dash and busybox.

- [ ] **Step 2: Ubuntu 24.04 VM — the socket-activation case**

```bash
sudo ./harden-server.sh --user deploy --pubkey-file /tmp/k.pub --dry-run
sudo ./harden-server.sh --user deploy --pubkey-file /tmp/k.pub --allow-port 443/tcp
sudo ss -tlnp | grep sshd
```

Expected: listening on 2222, **not** 22. Verify login from a second terminal before closing the first. Then:

```bash
sudo ./harden-server.sh --user deploy --pubkey-file /tmp/k.pub    # idempotency
sudo ./audit-server.sh --ssh-port 2222 --user deploy --ssh-audit
```

Expected: no duplicate users, UFW rules, fstab lines or sudoers entries; audit clean; ssh-audit reports no failures.

- [ ] **Step 3: Debian 12 VM — the auditd trap**

```bash
sudo ./harden-server.sh --user deploy --pubkey-file /tmp/k.pub --crowdsec --docker
sudo auditctl -l | wc -l
```

Expected: non-zero. A zero here means the `augenrules` "No change" trap has returned.

```bash
sudo findmnt /dev/shm     # expect nosuid,nodev and NO noexec, because --docker
```

- [ ] **Step 4: Partial re-hardening without credentials**

On both VMs:

```bash
sudo ./harden-server.sh --only ufw
sudo ./harden-server.sh --only auditd
sudo ./harden-server.sh --only sysctl,perms,shm
sudo ./harden-server.sh --only user --user deploy      # no --pubkey
```

Expected: all succeed. The last reports the existing key fingerprint and changes nothing.

- [ ] **Step 5: Lockout guard**

```bash
sudo mv /etc/ssh/sshd_config.d/99-hardening.conf /root/
sudo ./harden-server.sh --only ssh          # expect refusal, exit 2
sudo mv /root/99-hardening.conf /etc/ssh/sshd_config.d/
```

Expected: refuses with the AllowUsers explanation and exits 2 without writing anything.

- [ ] **Step 6: Non-Debian host — the harden-auditd.sh parity case**

On a Fedora or Rocky VM:

```bash
sudo ./harden-server.sh --only auditd --no-install
```

Expected: runs and loads rules rather than exiting "unsupported distro".

- [ ] **Step 7: Containers**

Debian LXC, Ubuntu 24.04 LXC, Alpine LXC:

```bash
./harden-lxc.sh --user deploy --pubkey-file /root/k.pub
./harden-lxc.sh --user deploy --pubkey-file /root/k.pub    # idempotency
./harden-lxc.sh --only firewall
./harden-lxc.sh --only perms --host-type lxd
./harden-lxc.sh --only perms --host-type pve
```

Expected: Ubuntu LXC listens on 2222 not 22; Alpine completes with the `pam` skip notice; LXD wording never says `pct`; PVE wording does; auto-detection on a Proxmox CT reports `lxc-generic` and names both ecosystems.

- [ ] **Step 8: Auditor regression sweep**

```bash
sudo ./audit-server.sh --ssh-port 2222 --user deploy
echo "exit=$?"
sudo ./audit-server.sh --ssh-port 2222 --user deploy --remediate --dry-run
sudo ./audit-server.sh --ssh-port 2222 --user deploy --fix-script /tmp/fix.sh
```

Expected: exit 0 on a hardened host; the dry run proposes nothing destructive; the fix script has mode 700 and comments out every `[manual]` and install command.

- [ ] **Step 9: Record and commit**

```bash
git commit --allow-empty -m "test: record burn-in results across Ubuntu 24.04, Debian 12, Fedora and LXC"
```

---

## Self-Review Notes

Spec coverage verified section by section:

| Spec section | Tasks |
|---|---|
| §1 Module system | 2, 3, 4, 5, 10 |
| §2 Absorbing harden-auditd.sh | 8 |
| §3 SSH crypto | 7, 12 |
| §4 Socket activation | 6, 12, 13 |
| §5 kernelmod / pam / shm | 9, 12 |
| §6 Container host neutrality | 11, 15 |
| §7 Auditor additions | 13, 14 |
| §7 Consistency check | 16 |
| Testing | 1, 18 |
| Deferred work | Documented in the spec; Task 14 explains the kernel-cmdline refusal in the checker's remediation text |

Naming verified consistent across tasks: `MODULES_ALL`, `MODULES_DEFAULT_OFF`, `MODULES_NEED_APT`, `in_list`, `select_modules`, `validate_module_names`, `list_modules`, `module_requires_apt`, `module_requires_user`, `module_requires_allowusers`, `need_pubkey_for_user`, `resolve_allowusers`, `ALLOW_USERS`, `run`, `write_file`, `DRY_RUN`, `ssh_socket_active`, `verify_ssh_listener`, `SSH_ACTIVATION`, `detect_container_host`, `host_hint`, `HOST_TYPE`, `SSHD_DROPIN`.

Task 3 defines `module_requires_*` as stubs and Task 4 replaces them — deliberate, so each task is independently testable rather than one being broken until the next lands.
